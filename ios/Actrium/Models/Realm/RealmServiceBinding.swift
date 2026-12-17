import Actr
import ActrBindings
import ActriumCore
import Foundation
import os

/// iOS port of the macOS Realm Service binding. Kept: the per-tab binding
/// actor, event subscription routing with generation arbitration, Service
/// DataStream reply registration, and the shared recovery machinery.
/// Not ported (macOS-only surfaces):
/// - ACTR Discovery page routing (`handlingDiscoveryEvents` / `discover`);
/// - connection handoff for Local Front replacement (`replacingConnection`,
///   `prepareForSwitch`, `localFrontHandoff`).
struct RealmServiceError: LocalizedError {
    let message: String
    var errorDescription: String? { message }
}

nonisolated struct RealmDiscoveryConnectionChanged: LocalizedError {
    static let code = "discovery_service_changed"
    var errorDescription: String? {
        "The Service connection changed during discovery. Refresh to check the new connection."
    }
}

typealias RealmDiscoveryValidation = @Sendable () throws -> Void

extension RealmServiceFailure {
    init(serviceError error: Error) {
        guard let error = error as? ActrBindings.ActrError else {
            self.init(error: error)
            return
        }
        let code: String
        let details: [String: String]?
        switch error {
        case .Unavailable(let msg): (code, details) = ("unavailable", ["msg": msg])
        case .ConnectionNotReady(let info):
            (code, details) = ("connection_not_ready", info.retryAfterMs.map { ["retryAfterMs": String($0)] })
        case .TimedOut: (code, details) = ("timed_out", nil)
        case .NotFound(let msg): (code, details) = ("not_found", ["msg": msg])
        case .PermissionDenied(let msg): (code, details) = ("permission_denied", ["msg": msg])
        case .InvalidArgument(let msg): (code, details) = ("invalid_argument", ["msg": msg])
        case .UnknownRoute(let msg): (code, details) = ("unknown_route", ["msg": msg])
        case .DependencyNotFound(let serviceName, let detail):
            (code, details) = ("dependency_not_found", ["serviceName": serviceName, "detail": detail])
        case .DecodeFailure(let msg): (code, details) = ("decode_failure", ["msg": msg])
        case .NotImplemented(let msg): (code, details) = ("not_implemented", ["msg": msg])
        case .Internal(let msg): (code, details) = ("internal", ["msg": msg])
        case .Config(let msg): (code, details) = ("config", ["msg": msg])
        case .DeliveryUncertain(let operationId, let cause):
            (code, details) = ("delivery_uncertain", ["operationId": operationId, "cause": cause])
        }
        self.init(code: code, message: error.localizedDescription, details: details)
    }
}

nonisolated protocol RealmServiceBindingHandle: AnyObject, Sendable {
    var id: UUID { get }
    func call(_ request: RealmServiceCall) async throws -> Data
    func subscribe(events: [String], generation: UInt64) async throws
    func suspendEvents(ifGeneration generation: UInt64) async
    func stop() async
}

nonisolated protocol RealmServiceUploading: RealmServiceBindingHandle {
    func callUpload(_ request: RealmServiceCall, _ upload: RealmServiceCall.Upload) async throws -> Data
}

nonisolated protocol RealmServiceReplyStreaming: RealmServiceBindingHandle {
    func registerReplyStream(
        _ streamId: String, subscriptionId: UUID,
        deliver: @escaping @Sendable (ActrBindings.DataChunk) async -> Void,
        fail: @escaping @Sendable (RealmServiceFailure) async -> Void
    ) async throws
    func unregisterReplyStream(_ subscriptionId: UUID) async
}

/// Filters chunks from peers other than the Service selected for the stream.
private final class RealmServiceDataChunkCallback: ActrBindings.ServiceReplyStreamCallback {
    private let expectedSender: ActrBindings.ActrId
    private let onChunk: @Sendable (ActrBindings.DataChunk) async -> Void
    private let onFailure: @Sendable (RealmServiceFailure) async -> Void

    init(
        expectedSender: ActrBindings.ActrId,
        onChunk: @escaping @Sendable (ActrBindings.DataChunk) async -> Void,
        onFailure: @escaping @Sendable (RealmServiceFailure) async -> Void
    ) {
        self.expectedSender = expectedSender
        self.onChunk = onChunk
        self.onFailure = onFailure
    }

    func onStream(chunk: ActrBindings.DataChunk, sender: ActrBindings.ActrId) async throws {
        guard sender == expectedSender else { return }
        await onChunk(chunk)
    }

    func onHistoryFull() async {
        await onFailure(RealmServiceFailure(
            code: "realm_service_stream_sequence_history_full",
            message: "The Service reply has too many gaps in its sequence history."
        ))
    }
}

/// A lock-protected intake snapshot for the nonisolated Rust event callback.
/// The MainActor registry remains authoritative; queued delivery rechecks each
/// captured subscription ID so a replacement can never inherit an old event.
private final class RealmServiceEventRoutingSnapshot: @unchecked Sendable {
    private let lock = NSLock()
    private var subscriptions: [UUID: (bindingId: UUID, events: Set<String>)] = [:]

    func replace(with subscriptions: [UUID: (bindingId: UUID, events: Set<String>)]) {
        lock.lock()
        self.subscriptions = subscriptions
        lock.unlock()
    }

    func matching(bindingId: UUID, event: String) -> [UUID] {
        lock.lock()
        defer { lock.unlock() }
        return subscriptions.compactMap { subscriptionId, subscription in
            subscription.bindingId == bindingId && subscription.events.contains(event)
                ? subscriptionId : nil
        }
    }
}

@MainActor
final class RealmServiceBindings {
    static let shared = RealmServiceBindings()
    private struct ReplyStreamKey: Hashable {
        let bindingId: UUID
        let streamId: String
    }
    private struct ReplyRegistration {
        let session: GuestSessionKey
        let key: ReplyStreamKey
        let binding: any RealmServiceReplyStreaming
        let task: Task<Void, Error>
        var lastSequence: UInt64 = 0
    }
    private struct ReplyTeardown {
        let subscriptionId: UUID
        let task: Task<Void, Never>
    }
    private struct AssuranceSource {
        let scope: RealmDiscoveryAssuranceScope
        let snapshot: RealmDiscoverySnapshot
        let validate: RealmDiscoveryValidation
        var review: RealmDiscoveryAssuranceReview?
        var pendingReview: UUID?
    }
    private var discoveryRequests: [UUID: UUID] = [:]
    private var assuranceSources: [UUID: AssuranceSource] = [:]
    private var bindings: [GuestSessionKey: any RealmServiceBindingHandle] = [:]
    private var replyStreams: [UUID: ReplyRegistration] = [:]
    private var replyTeardowns: [ReplyStreamKey: ReplyTeardown] = [:]
    private var bindingSessions: [UUID: GuestSessionKey] = [:]
    private var subscriptions: [UUID: (bindingId: UUID, events: Set<String>)] = [:]
    private let routingSnapshot = RealmServiceEventRoutingSnapshot()
    private var pendingSubscriptions: [UUID: GuestSessionKey] = [:]
    private var cancelledSubscriptions: Set<UUID> = []
    private var eventGeneration: UInt64 = 0
    private var bindingEventGenerations: [UUID: UInt64] = [:]
    var eventHandler: ((GuestSessionKey, RealmServiceEvent) -> Void)?
    var replyStreamHandler: ((GuestSessionKey, RealmServiceEvent) async -> Void)?
    /// Every open tab across live windows, used by ACTR Discovery to enumerate
    /// the Realm tabs it may inspect. Wired from `BrowserViewModel.init`.
    var openTabs: @MainActor () -> [Tab] = { [] }

    /// Resolves a tab's binding for discovery. Restored tabs can share a UUID
    /// across windows, so an ambiguous tab id (more than one matching session)
    /// resolves to nil rather than guessing which window the caller meant.
    func binding(for tabId: UUID) -> RealmServiceBinding? {
        let matches = bindings.compactMap { session, handle -> (any RealmServiceBindingHandle)? in
            session.tabId == tabId ? handle : nil
        }
        guard matches.count == 1 else { return nil }
        return matches.first as? RealmServiceBinding
    }

    private func updateRoutingSnapshot() {
        routingSnapshot.replace(with: subscriptions)
    }

    func attach(_ binding: any RealmServiceBindingHandle, to tabId: UUID, windowId: UUID? = nil) {
        remove(tabId, windowId: windowId)
        let session = GuestSessionKey(tabId: tabId, windowId: windowId)
        bindings[session] = binding
        bindingSessions[binding.id] = session
    }

    func remove(_ tabId: UUID, windowId: UUID? = nil) {
        discoveryRequests.removeValue(forKey: tabId)
        assuranceSources = assuranceSources.filter {
            $0.key != tabId && $0.value.scope.sourceTabId != tabId
        }
        let session = GuestSessionKey(tabId: tabId, windowId: windowId)
        retireReplyStreams(for: session)
        guard let binding = bindings.removeValue(forKey: session) else { return }
        bindingSessions.removeValue(forKey: binding.id)
        bindingEventGenerations.removeValue(forKey: binding.id)
        subscriptions = subscriptions.filter { $0.value.bindingId != binding.id }
        updateRoutingSnapshot()
        Task { await binding.stop() }
    }

    /// Releases every binding owned by one window when that window closes.
    /// Guest sessions keyed by a nil window are not owned by any window.
    func removeWindow(_ windowId: UUID) {
        let sessions = bindings.keys.filter { $0.windowId == windowId }
        for session in sessions {
            remove(session.tabId, windowId: windowId)
        }
    }

    // MARK: - ACTR Discovery

    /// Runs one Discovery operation for the iOS React Native bridge and returns
    /// the terminal reply. Progress updates are published through `publish`
    /// (the bridge forwards them as `realmDiscoveryProgress` events). Failures
    /// are converted to a `.failure` reply, matching the macOS shell, so the
    /// caller never sees a thrown error for a user-visible discovery failure.
    func discoveryReply(
        for request: RealmDiscoveryRequest, from tabId: UUID,
        publish: @escaping @MainActor (RealmDiscoveryProgress) async -> Void
    ) async throws -> RealmDiscoveryReply {
        let failure: RealmServiceFailure
        do {
            let (payload, validate) = try await discoveryPayload(
                for: request.operation, requestID: request.id, from: tabId
            ) { update, validate in
                // Re-validate on the main actor before emitting: a concurrent
                // RPC may have published a different connection after the
                // actor-side check, so a stale update must not escape.
                try await Self.publishDiscoveryUpdate(update, validate: validate, publish: publish)
            }
            // The terminal reply must pass the same consumer-side check before
            // it is reported as a success.
            try validate()
            return RealmDiscoveryReply(id: request.id, payload: payload)
        } catch let error as AssuranceFailure {
            failure = RealmServiceFailure(code: error.code, message: "Verifier details are unavailable.")
        } catch let error as RealmDiscoveryConnectionChanged {
            failure = RealmServiceFailure(
                code: RealmDiscoveryConnectionChanged.code, message: error.localizedDescription
            )
        } catch {
            failure = RealmServiceFailure(serviceError: error)
        }
        return RealmDiscoveryReply(id: request.id, payload: .failure(failure))
    }

    /// Re-runs the discovery connection validator on the consuming main actor,
    /// then delivers the update. Extracted so the delivery ordering (validate
    /// before publish) is regression-tested without a live Realm.
    @MainActor
    static func publishDiscoveryUpdate(
        _ update: RealmDiscoveryProgress,
        validate: @escaping RealmDiscoveryValidation,
        publish: @escaping @MainActor (RealmDiscoveryProgress) async -> Void
    ) async throws {
        try validate()
        await publish(update)
    }

    private func discoveryPayload(
        for operation: RealmDiscoveryRequest.Operation, requestID: UUID, from tabId: UUID,
        publish: @escaping @MainActor (RealmDiscoveryProgress, @escaping RealmDiscoveryValidation) async throws -> Void
    ) async throws -> (RealmDiscoveryReply.Payload, RealmDiscoveryValidation) {
        let tabs = openTabs()
        guard tabs.contains(where: { $0.id == tabId && $0.systemTabType == .actrDiscovery }) else {
            throw RealmServiceError(message: "The ACTR Discovery tab is no longer available.")
        }
        switch operation {
        case .listTabs:
            discoveryRequests.removeValue(forKey: tabId)
            assuranceSources.removeValue(forKey: tabId)
            let sources = tabs.compactMap { tab -> RealmDiscoveryTab? in
                guard let binding = binding(for: tab.id) else { return nil }
                return RealmDiscoveryTab(
                    tabId: tab.id, bindingId: binding.id, title: tab.title, realm: binding.connection.realm
                )
            }
            return (.tabs(sources), {})
        case .discover(let sourceTabId, let sourceBindingId):
            discoveryRequests[tabId] = requestID
            assuranceSources.removeValue(forKey: tabId)
            guard tabs.contains(where: { $0.id == sourceTabId }), let binding = binding(for: sourceTabId) else {
                throw RealmServiceError(message: "The source Realm tab is no longer available.")
            }
            guard binding.id == sourceBindingId else {
                throw RealmServiceError(
                    message: "The selected Realm Front changed. Return to Realm Tabs and select it again."
                )
            }
            let result = try await binding.discover { @MainActor update, validate in
                try self.validateDiscoverySource(binding, sourceTabId: sourceTabId, discoveryTabId: tabId)
                try await publish(update, validate)
            }
            try validateDiscoverySource(binding, sourceTabId: sourceTabId, discoveryTabId: tabId)
            guard discoveryRequests[tabId] == requestID else { throw CancellationError() }
            let graph = result.snapshot
            let snapshot = RealmDiscoverySnapshot(
                realm: graph.realm, frontPackage: graph.frontPackage, primaryPackage: graph.primaryPackage,
                packages: graph.packages, connection: graph.connection, instances: graph.instances,
                discoveryId: requestID
            )
            let scope = RealmDiscoveryAssuranceScope(
                tabId: tabId, sourceTabId: sourceTabId, sourceBindingId: sourceBindingId, discoveryId: requestID
            )
            assuranceSources[tabId] = AssuranceSource(scope: scope, snapshot: snapshot, validate: result.validate)
            return (.snapshot(snapshot), result.validate)
        case .getApplicationAssurance(let scope):
            return try await reviewAssurance(scope, requestID: requestID, tabId: tabId)
        case .queryActrAssuranceDetail(let scope, let reviewId, let actrId, let digest):
            return try await reviewDetail(scope, reviewId: reviewId, actrId: actrId, digest: digest, tabId: tabId)
        }
    }

    private struct AssuranceFailure: Error {
        let code: String
    }

    private struct AssuranceResult: Decodable {
        let application: RealmDiscoveryApplicationHealth
        let rows: [RealmDiscoveryActrHealth]
    }

    private func assuranceSource(
        _ scope: RealmDiscoveryAssuranceScope, tabId: UUID
    ) throws -> (AssuranceSource, RealmServiceBinding) {
        guard scope.tabId == tabId, let context = assuranceSources[tabId], context.scope == scope,
              let binding = binding(for: scope.sourceTabId), binding.id == scope.sourceBindingId else {
            throw RealmDiscoveryConnectionChanged()
        }
        try validateDiscoverySource(binding, sourceTabId: scope.sourceTabId, discoveryTabId: tabId)
        try context.validate()
        return (context, binding)
    }

    private func reviewAssurance(
        _ scope: RealmDiscoveryAssuranceScope, requestID: UUID, tabId: UUID
    ) async throws -> (RealmDiscoveryReply.Payload, RealmDiscoveryValidation) {
        let (context, binding) = try assuranceSource(scope, tabId: tabId)
        assuranceSources[tabId]?.pendingReview = requestID
        let result = try await binding.getApplicationAssurance(in: context.snapshot, validate: context.validate)
        _ = try assuranceSource(scope, tabId: tabId)
        guard assuranceSources[tabId]?.pendingReview == requestID else { throw CancellationError() }
        let payload = result.valueJson.flatMap {
            try? JSONDecoder().decode(AssuranceResult.self, from: Data($0.utf8))
        }
        let review = RealmDiscoveryAssuranceReview(
            source: scope, reviewId: requestID,
            application: payload?.application ?? RealmDiscoveryApplicationHealth(
                unavailableCode: result.unavailableCode ?? "ASSURANCE_INVALID"
            ),
            rows: payload?.rows ?? []
        )
        assuranceSources[tabId]?.review = review
        return (.assurance(review), context.validate)
    }

    private func reviewDetail(
        _ scope: RealmDiscoveryAssuranceScope, reviewId: UUID, actrId: String, digest: String, tabId: UUID
    ) async throws -> (RealmDiscoveryReply.Payload, RealmDiscoveryValidation) {
        let (context, binding) = try assuranceSource(scope, tabId: tabId)
        func stillCurrent(_ review: RealmDiscoveryAssuranceReview?) -> Bool {
            guard review?.reviewId == reviewId else { return false }
            let now = UInt64(max(0, Date().timeIntervalSince1970 * 1000))
            return review?.rows.contains {
                $0.actrId == actrId && $0.stateDigestHex == digest && ($0.validUntilMs ?? 0) > now
            } == true
        }
        guard stillCurrent(context.review) else { throw AssuranceFailure(code: "STATE_CHANGED") }
        let result = try await binding.getActrAssuranceDetail(
            in: context.snapshot, actrId: actrId, digest: digest, validate: context.validate
        )
        let (latest, _) = try assuranceSource(scope, tabId: tabId)
        guard stillCurrent(latest.review) else { throw AssuranceFailure(code: "STATE_CHANGED") }
        guard let json = result.valueJson else {
            throw AssuranceFailure(code: result.unavailableCode ?? "ASSURANCE_INVALID")
        }
        let detail = try JSONDecoder().decode(RealmDiscoveryAssuranceEvidence.self, from: Data(json.utf8))
        return (
            .assuranceDetail(RealmDiscoveryAssuranceDetail(reviewId: reviewId, evidence: detail)),
            context.validate
        )
    }

    /// The discovery tab and its source tab must both still be open for a
    /// snapshot or assurance result to stay valid. Throws
    /// `RealmDiscoveryConnectionChanged` (code `discovery_service_changed`) so
    /// the React Native page clears partial graph data instead of keeping a
    /// stale connection after the source closes or is replaced.
    func validateDiscoverySourceTabs(sourceTabId: UUID, discoveryTabId: UUID) throws {
        let tabs = openTabs()
        guard tabs.contains(where: { $0.id == discoveryTabId && $0.systemTabType == .actrDiscovery }),
              tabs.contains(where: { $0.id == sourceTabId }) else {
            throw RealmDiscoveryConnectionChanged()
        }
    }

    private func validateDiscoverySource(
        _ binding: RealmServiceBinding, sourceTabId: UUID, discoveryTabId: UUID
    ) throws {
        try validateDiscoverySourceTabs(sourceTabId: sourceTabId, discoveryTabId: discoveryTabId)
        guard self.binding(for: sourceTabId) === binding else {
            throw RealmDiscoveryConnectionChanged()
        }
    }

    func call(_ request: RealmServiceCall, tabId: UUID, windowId: UUID? = nil) async throws -> Data {
        let session = try session(for: tabId, windowId: windowId, allowsTabFallback: false)
        guard let binding = bindings[session] else {
            throw RealmServiceError(message: "The tab has no Realm Service.")
        }
        return try await binding.call(request)
    }

    /// Uploads carry only a tab ID, so an exact `(tabId, nil)` session wins and
    /// else the tab must have exactly one live windowed binding. An ambiguous
    /// restored tab cannot pick a side without a window ID.
    func upload(_ request: RealmServiceCall, tabId: UUID, windowId: UUID? = nil) async throws -> Data {
        let session = try session(for: tabId, windowId: windowId, allowsTabFallback: true)
        guard let binding = bindings[session] else {
            throw RealmServiceError(message: "The tab has no Realm Service.")
        }
        guard let upload = request.upload else {
            throw RealmServiceError(message: "The Service call has no upload transaction.")
        }
        guard let uploading = binding as? any RealmServiceUploading else {
            throw RealmServiceError(message: "The native Realm Service upload bridge is unavailable.")
        }
        AppLogger.reactNative.notice(
            "[RealmServiceUpload] action=\(upload.action.rawValue) tab=\(tabId.uuidString) "
                + "route=\(request.route) fileId=\(upload.fileId?.uuidString ?? "nil")"
        )
        do {
            return try await uploading.callUpload(request, upload)
        } catch {
            AppLogger.reactNative.error(
                "[RealmServiceUpload] action=\(upload.action.rawValue) failed tab=\(tabId.uuidString) "
                    + "error=\(error.localizedDescription)"
            )
            throw error
        }
    }

    private func session(
        for tabId: UUID, windowId: UUID?, allowsTabFallback: Bool
    ) throws -> GuestSessionKey {
        let exact = GuestSessionKey(tabId: tabId, windowId: windowId)
        if bindings[exact] != nil { return exact }
        guard allowsTabFallback else {
            throw RealmServiceError(message: "The tab has no Realm Service.")
        }
        let matches = bindings.keys.filter { $0.tabId == tabId }
        guard matches.count == 1, let session = matches.first else {
            throw RealmServiceError(
                message: matches.isEmpty
                    ? "The tab has no Realm Service."
                    : "The tab has a Realm Service in more than one window."
            )
        }
        return session
    }

    func subscribe(_ request: RealmServiceEventSubscription, tabId: UUID, windowId: UUID? = nil) async throws {
        let session = GuestSessionKey(tabId: tabId, windowId: windowId)
        if let streamId = request.streamId {
            guard request.events.isEmpty else {
                throw RealmServiceError(message: "A DataStream registration must contain only a stream ID.")
            }
            try await subscribeReplyStream(streamId, subscriptionId: request.id, session: session)
            return
        }
        guard let binding = bindings[session] else {
            throw RealmServiceError(message: "The tab has no Realm Service.")
        }
        pendingSubscriptions[request.id] = session
        eventGeneration &+= 1
        let generation = eventGeneration
        bindingEventGenerations[binding.id] = generation
        // The actor may publish as soon as subscribe selects its event peer,
        // before the subscribe reply reaches the JavaScript caller.
        // Register first so publish can already address this subscription.
        subscriptions[request.id] = (binding.id, Set(request.events))
        updateRoutingSnapshot()
        defer {
            pendingSubscriptions.removeValue(forKey: request.id)
            cancelledSubscriptions.remove(request.id)
        }
        func rollback() async {
            subscriptions.removeValue(forKey: request.id)
            updateRoutingSnapshot()
            if !subscriptions.values.contains(where: { $0.bindingId == binding.id }) {
                // This request may be an older, superseded generation. If it
                // removes the last routing entry, tear down the latest peer
                // selected for the binding rather than leaving it enabled.
                let teardownGeneration = bindingEventGenerations[binding.id] ?? generation
                await binding.suspendEvents(ifGeneration: teardownGeneration)
            }
        }
        do {
            try await binding.subscribe(events: request.events, generation: generation)
        } catch {
            await rollback()
            throw error
        }
        guard bindings[session] === binding, !cancelledSubscriptions.contains(request.id) else {
            await rollback()
            throw CancellationError()
        }
    }

    func unsubscribe(_ subscriptionId: UUID, tabId: UUID, windowId: UUID? = nil) {
        let session = GuestSessionKey(tabId: tabId, windowId: windowId)
        if failReplyStream(subscriptionId, session: session) { return }
        if pendingSubscriptions[subscriptionId] == session {
            cancelledSubscriptions.insert(subscriptionId)
            return
        }
        guard let existing = subscriptions[subscriptionId],
              bindingSessions[existing.bindingId] == session,
              let binding = bindings[session] else { return }
        subscriptions.removeValue(forKey: subscriptionId)
        updateRoutingSnapshot()
        if !subscriptions.values.contains(where: { $0.bindingId == existing.bindingId }),
           let generation = bindingEventGenerations[existing.bindingId] {
            Task { @MainActor in
                // A new subscription may have appeared before this task runs.
                guard !subscriptions.values.contains(where: {
                    $0.bindingId == existing.bindingId
                }) else { return }
                await binding.suspendEvents(ifGeneration: generation)
            }
        }
    }

    private func subscribeReplyStream(
        _ streamId: String, subscriptionId: UUID, session: GuestSessionKey
    ) async throws {
        guard let binding = bindings[session] as? any RealmServiceReplyStreaming,
              replyStreams[subscriptionId] == nil else {
            throw RealmServiceError(message: "The tab has no available Realm Service DataStream binding.")
        }
        let key = ReplyStreamKey(bindingId: binding.id, streamId: streamId)
        guard !replyStreams.values.contains(where: { $0.key == key }) else {
            throw RealmServiceError(message: "The Service DataStream is already registered.")
        }
        let registration = Task {
            try await waitForReplyTeardown(key)
            try Task.checkCancellation()
            try await binding.registerReplyStream(streamId, subscriptionId: subscriptionId) { [weak self] chunk in
                await self?.publishReplyChunk(chunk, subscriptionId: subscriptionId)
            } fail: { [weak self] failure in
                await self?.publishReplyFailure(failure, subscriptionId: subscriptionId)
            }
        }
        replyStreams[subscriptionId] = ReplyRegistration(
            session: session, key: key, binding: binding, task: registration
        )
        do {
            try await registration.value
            guard replyStreams[subscriptionId]?.binding === binding else { throw CancellationError() }
        } catch {
            _ = failReplyStream(subscriptionId, session: session)
            throw error
        }
    }

    private func waitForReplyTeardown(_ key: ReplyStreamKey) async throws {
        let deadline = ContinuousClock.now + .seconds(5)
        while replyTeardowns[key] != nil {
            guard ContinuousClock.now < deadline else {
                throw RealmServiceError(message: "The previous Service reply stream is still closing. Retry registration.")
            }
            try await Task.sleep(for: .milliseconds(25))
        }
    }

    private func publishReplyChunk(_ chunk: ActrBindings.DataChunk, subscriptionId: UUID) async {
        guard let stream = replyStreams[subscriptionId] else { return }
        replyStreams[subscriptionId]?.lastSequence = max(stream.lastSequence, chunk.sequence)
        // The stream worker awaits delivery, so later frames cannot pass a failed frame.
        await replyStreamHandler?(stream.session, RealmServiceEvent(
            subscriptionId: subscriptionId, event: chunk.streamId, payload: chunk.payload, sequence: chunk.sequence
        ))
    }

    func failReplyStream(_ subscriptionId: UUID, session: GuestSessionKey) -> Bool {
        guard let stream = replyStreams[subscriptionId], stream.session == session else { return false }
        replyStreams.removeValue(forKey: subscriptionId)
        stream.task.cancel()
        if replyTeardowns[stream.key] != nil { return true }
        let teardown = Task {
            // FFI can finish even after cancellation. A same-ID replacement must
            // wait for both registration and its native cleanup before starting.
            _ = await stream.task.result
            await stream.binding.unregisterReplyStream(subscriptionId)
            if replyTeardowns[stream.key]?.subscriptionId == subscriptionId {
                replyTeardowns.removeValue(forKey: stream.key)
            }
        }
        replyTeardowns[stream.key] = ReplyTeardown(subscriptionId: subscriptionId, task: teardown)
        return true
    }

    private func publishReplyFailure(_ failure: RealmServiceFailure, subscriptionId: UUID) async {
        guard let session = replyStreams[subscriptionId]?.session,
              let event = retireReplyForFailure(failure, subscriptionId: subscriptionId) else { return }
        await replyStreamHandler?(session, event)
    }

    func retireReplyForFailure(
        _ failure: RealmServiceFailure, subscriptionId: UUID, expectedTab: UUID? = nil,
        replacingSequence: UInt64? = nil
    ) -> RealmServiceEvent? {
        guard let stream = replyStreams[subscriptionId],
              expectedTab == nil || expectedTab == stream.session.tabId,
              failReplyStream(subscriptionId, session: stream.session) else { return nil }
        let nextSequence = stream.lastSequence < UInt64.max ? stream.lastSequence + 1 : UInt64.max
        return RealmServiceEvent(
            subscriptionId: subscriptionId, event: stream.key.streamId, payload: Data(),
            sequence: replacingSequence ?? nextSequence, failure: failure
        )
    }

    private func retireReplyStreams(for session: GuestSessionKey) {
        for id in replyStreams.filter({ $0.value.session == session }).keys {
            unsubscribe(id, tabId: session.tabId, windowId: session.windowId)
        }
    }

    nonisolated func publish(bindingId: UUID, event: String, payload: Data) {
        // Capture ownership before hopping to the MainActor. Enumerating only
        // inside the task would let a replacement subscription inherit an
        // event that arrived while its predecessor was still registered.
        let eligible = routingSnapshot.matching(bindingId: bindingId, event: event)
        Task { @MainActor in
            guard let session = bindingSessions[bindingId] else { return }
            for subscriptionId in eligible {
                guard let subscription = subscriptions[subscriptionId],
                      subscription.bindingId == bindingId,
                      subscription.events.contains(event) else { continue }
                eventHandler?(session, RealmServiceEvent(
                    subscriptionId: subscriptionId, event: event, payload: payload
                ))
            }
        }
    }
}

/// The Rust callback is synchronous so `publish` snapshots eligible
/// subscriptions before any executor hop can observe a replacement.
final class RealmServiceEventRelay: ActrBindings.ServiceEventListener, @unchecked Sendable {
    private let bindingId: UUID
    private let registry: RealmServiceBindings

    init(bindingId: UUID, registry: RealmServiceBindings) {
        self.bindingId = bindingId
        self.registry = registry
    }

    func onEvent(event: ActrBindings.ServiceEventBridge) {
        registry.publish(
            bindingId: bindingId, event: event.event, payload: event.payload
        )
    }
}

/// The discovery and peer-selection surface used by Service event routing.
/// Internal so tests can drive out-of-order discoveries without a live Realm.
protocol RealmServiceEventReference: AnyObject, Sendable {
    func discoverService(serviceType: ActrBindings.ActrType) async throws -> ActrBindings.ActrId
    func setServiceEventPeer(peer: ActrBindings.ActrId?) throws
}

extension ActrRefWrapper: RealmServiceEventReference {}

/// Owns the Front's authenticated event peer. Discovery suspends, so the
/// generation is checked again when its result is committed: an older
/// subscription or a retired renderer must never overwrite a newer selection.
actor RealmServiceEventPeerController {
    private var generation: UInt64 = 0
    private var reference: (any RealmServiceEventReference)?
    private(set) var peer: ActrBindings.ActrId?
    private var discoverySequence: UInt64 = 0
    private var committedDiscoverySequence: UInt64 = 0

    struct Discovery: Sendable {
        let target: ActrBindings.ActrId
        fileprivate let generation: UInt64?
        fileprivate let sequence: UInt64
    }

    func select(
        generation: UInt64,
        reference: any RealmServiceEventReference,
        target: ActrBindings.ActrId
    ) throws {
        self.generation = max(self.generation, generation)
        guard self.generation == generation else { throw CancellationError() }
        // The caller has already established this exact RuntimeConnection.
        // Never rediscover and publish a different peer before its Attach succeeds.
        try reference.setServiceEventPeer(peer: target)
        self.reference = reference
        peer = target
        committedDiscoverySequence = discoverySequence
    }

    /// A generation snapshot for `call` only when a subscription is active.
    /// A call that started before the first subscription must not select a peer.
    func activeGeneration() -> UInt64? {
        reference == nil ? nil : generation
    }

    /// Strictly rediscover the Service for an RPC. The returned discovery is only
    /// a candidate: event routing changes after its replacement Attach succeeds.
    func resolve(
        ifGeneration generation: UInt64?,
        reference: any RealmServiceEventReference,
        serviceType: ActrBindings.ActrType
    ) async throws -> Discovery {
        discoverySequence &+= 1
        let sequence = discoverySequence
        let target = try await reference.discoverService(serviceType: serviceType)
        return Discovery(target: target, generation: generation, sequence: sequence)
    }

    /// Publish a successfully attached RuntimeConnection without letting a slow,
    /// older discovery overwrite a newer selection or revive a cleared peer.
    func commit(
        _ discovery: Discovery,
        reference: any RealmServiceEventReference,
        target: ActrBindings.ActrId
    ) {
        guard let generation = discovery.generation else { return }
        refresh(
            ifGeneration: generation, reference: reference, target: target,
            sequence: discovery.sequence
        )
    }

    /// Follow Service rediscovery without reviving a cleared subscription,
    /// overwriting a newer generation, or committing an older discovery result.
    /// Event-routing failure must not fail RPC.
    private func refresh(
        ifGeneration generation: UInt64,
        reference: any RealmServiceEventReference,
        target: ActrBindings.ActrId,
        sequence: UInt64
    ) {
        guard self.generation == generation, self.reference != nil,
              sequence >= committedDiscoverySequence else { return }
        do {
            try reference.setServiceEventPeer(peer: target)
            self.reference = reference
            peer = target
            committedDiscoverySequence = sequence
        } catch {
            return
        }
    }

    func suspend(ifGeneration generation: UInt64) {
        // The manager may already have issued a newer generation whose
        // discovery never reached this actor. That newer empty-set teardown
        // must still clear the current peer; only an older teardown is stale.
        guard generation >= self.generation else { return }
        clear()
    }

    func clear() {
        // Invalidate an in-flight discovery as well as the committed peer.
        generation &+= 1
        try? reference?.setServiceEventPeer(peer: nil)
        reference = nil
        peer = nil
    }
}

actor RealmServiceBinding: RealmServiceReplyStreaming, RealmServiceUploading {
    private struct Provider: Decodable {
        struct Signaling: Decodable {
            let url: String
            let priority: Int
        }

        struct Ice: Decodable {
            let urls: [String]
        }

        let signaling: [Signaling]
        let ice: [Ice]
    }

    private struct ProfileDocument: Decodable {
        let provider: Provider
    }

    struct Connection: Equatable, Sendable {
        let realm: String
        let providerId: String
        let issuerURL: String
        let signalingURL: String
        let stunURLs: [String]
        let turnURLs: [String]

        init(profile: AppProfileInfo, verifiedProfileBody: Data) throws {
            let provider = try JSONDecoder().decode(ProfileDocument.self, from: verifiedProfileBody).provider
            guard let signaling = provider.signaling.sorted(by: { $0.priority < $1.priority }).first,
                  URL(string: signaling.url)?.scheme?.lowercased() == "wss" else {
                throw RealmServiceError(message: "The verified Realm profile has invalid signaling information.")
            }
            let iceURLs = provider.ice.flatMap(\.urls)
            realm = profile.realmName
            providerId = profile.providerId
            issuerURL = profile.issuerUrl
            signalingURL = signaling.url
            stunURLs = iceURLs.filter { $0.hasPrefix("stun:") || $0.hasPrefix("stuns:") }
            turnURLs = iceURLs.filter { $0.hasPrefix("turn:") || $0.hasPrefix("turns:") }
        }
    }

    // Keep in step with the packaged Service startup in actr run.
    private static let actriumAttachEnabled = false
    private static let peerPreparationTimeoutMs: Int64 = 5_000

    struct RuntimeConnection: Sendable {
        let id = UUID()
        let reference: ActrRefWrapper
        let session: ActrPeerSessionWrapper?
        let target: ActrBindings.ActrId

        func call(route: String, capability: String, payload: Data, timeoutMs: UInt64) async throws -> Data {
            if let session {
                return try await session.call(
                    route: route, capability: capability, payload: payload, timeoutMs: timeoutMs
                )
            }
            return try await reference.callPeer(
                target: target, routeKey: route, requestPayload: payload, timeoutMs: Int64(timeoutMs)
            )
        }
    }

    private struct Capabilities: Decodable {
        struct Service: Decodable {
            let rpc: [String]?
            let events: [String]?
        }
        let hostModules: [String: Service]
    }

    let id: UUID
    private let directory = FileManager.default.temporaryDirectory
        .appendingPathComponent("actrium-front-" + UUID().uuidString, isDirectory: true)
    nonisolated let connection: Connection
    /// The runtime connection currently published for this tab. Discovery
    /// snapshots are validated against it so a retarget to a different Service
    /// under the same Front (which only changes `RuntimeConnection.id`) cannot
    /// keep handing out the old snapshot's assurance results.
    private nonisolated let publishedRuntimeID = OSAllocatedUnfairLock<UUID?>(initialState: nil)
    private let profile: AppProfileInfo
    private let front: Data
    private let metadata: ActriumSessionMetadata
    private let frontType: String
    private let trustedFrontKey: Data
    private let configuration: String
    private let serviceType: ActrBindings.ActrType
    /// Business routes declared by the verified Front manifest.
    let routes: Set<String>
    private let routeCapabilities: [String: String]
    private let events: Set<String>
    private let replyStreamsAllowed: Bool
    private let uploadsAllowed: Bool
    /// The tab this binding serves. Upload requests carry only a tab ID, so the
    /// binding resolves cached attachments with this stored identity.
    private let tabId: String
    private let uploadScope = RealmServiceUploadScope()
    private var uploads = RealmServiceUploadPins<RuntimeConnection>()
    private struct ReplyStream {
        let streamId: String
        let fail: @Sendable (RealmServiceFailure) async -> Void
        var connection: RuntimeConnection?
        var registered = false
        var cancelled = false
        var tearingDown = false
        var peerLost = false
    }
    private var replyStreams: [UUID: ReplyStream] = [:]
    private var replyPeerMonitor: Task<Void, Never>?
    private var activeReplyConnection: RuntimeConnection? {
        replyStreams.values.lazy.filter { !$0.cancelled && !$0.peerLost }.compactMap(\.connection).first
    }
    private let eventRelay: RealmServiceEventRelay
    private let eventPeers = RealmServiceEventPeerController()
    private var startup: (id: UUID, task: Task<RuntimeConnection, Error>)?
    private var recovery: (id: UUID, task: Task<RuntimeConnection, Error>, discoversTarget: Bool)?
    private var stopped = false

    /// MainActor-confined so the event relay can bind the shared registry;
    /// the browser creates bindings on the main actor.
    @MainActor
    init(
        profile: AppProfileInfo,
        verifiedProfileBody: Data,
        front: Data,
        metadata: ActriumSessionMetadata,
        trustedFrontKey: Data,
        capabilitiesJSON: String,
        permissions: [String],
        tabId: String
    ) throws {
        let connection = try Connection(profile: profile, verifiedProfileBody: verifiedProfileBody)
        let capabilities = try JSONDecoder().decode(Capabilities.self, from: Data(capabilitiesJSON.utf8))
        let services = ["service", "host:service"].compactMap { capabilities.hostModules[$0] }
        let streamRPC = Set(["service-stream", "host:service-stream"].flatMap {
            capabilities.hostModules[$0]?.rpc ?? []
        })
        // Verified session metadata owns Attach routes and capabilities. The
        // signed capability manifest additionally declares Service events.
        let declaredRoutes = Set(metadata.routes.map(\.route))
        try self.init(
            connection: connection,
            profile: profile,
            front: front,
            metadata: metadata,
            frontType: profile.packageType,
            serviceType: ActrBindings.ActrType(
                publisher: metadata.program.publisher,
                name: metadata.program.name,
                version: metadata.program.version
            ),
            trustedFrontKey: trustedFrontKey,
            routes: declaredRoutes,
            events: Set(services.flatMap { $0.events ?? [] }),
            replyStreamsAllowed: streamRPC.contains("register")
                && permissions.contains(where: { ["host:service-stream", "host:service-stream.register"].contains($0) }),
            uploadsAllowed: streamRPC.isSuperset(of: ["send", "closeUpload"])
                && permissions.contains("host:service-stream.send")
                && permissions.contains("host:service-stream.closeUpload")
                && metadata.programCapabilities.contains("host:service-stream.send"),
            tabId: tabId
        )
    }

    @MainActor
    private init(
        connection: Connection,
        profile: AppProfileInfo,
        front: Data,
        metadata: ActriumSessionMetadata,
        frontType: String,
        serviceType: ActrBindings.ActrType,
        trustedFrontKey: Data,
        routes: Set<String>,
        events: Set<String>,
        replyStreamsAllowed: Bool,
        uploadsAllowed: Bool,
        tabId: String
    ) throws {
        self.connection = connection
        self.profile = profile
        let bindingId = UUID()
        self.id = bindingId
        self.eventRelay = RealmServiceEventRelay(bindingId: bindingId, registry: .shared)
        self.front = front
        self.metadata = metadata
        self.frontType = frontType
        self.serviceType = serviceType
        self.trustedFrontKey = trustedFrontKey
        self.routes = routes
        self.routeCapabilities = metadata.routes.reduce(into: [String: String]()) { capabilities, route in
            capabilities[route.route] = route.capabilities.first
        }
        self.events = events
        self.replyStreamsAllowed = replyStreamsAllowed
        self.uploadsAllowed = uploadsAllowed
        self.tabId = tabId

        let encoder = JSONEncoder()
        encoder.outputFormatting = [.withoutEscapingSlashes]
        func literal<T: Encodable>(_ value: T) throws -> String {
            try String(decoding: encoder.encode(value), as: UTF8.self)
        }
        self.configuration = try """
        edition = 1
        [signaling]
        url = \(literal(connection.signalingURL))
        [issuer_endpoint]
        url = \(literal(connection.issuerURL))
        [deployment]
        realm = \(literal(connection.realm))
        [hyper]
        data_dir = \(literal(directory.path))
        [discovery]
        visible = false
        [webrtc]
        stun_urls = \(literal(connection.stunURLs))
        turn_urls = \(literal(connection.turnURLs))
        [[acl.rules]]
        permission = "allow"
        type = \(literal("\(serviceType.publisher)/\(serviceType.name)@\(serviceType.version)"))
        realm = "self"
        [[trust]]
        kind = "static"
        pubkey_b64 = \(literal(trustedFrontKey.base64EncodedString()))
        """
    }

    func call(_ request: RealmServiceCall) async throws -> Data {
        guard request.upload == nil, !stopped, routes.contains(request.route),
              (1...300_000).contains(request.timeoutMs), request.payload.count <= 1_048_576 else {
            throw RealmServiceError(message: "The Service call is outside this tab's declared capabilities.")
        }
        let eventGeneration = await eventPeers.activeGeneration()
        let connection = try await selectReplyConnection(eventGeneration: eventGeneration)
        guard !stopped else { throw CancellationError() }
        do {
            return try await connection.call(
                route: request.route,
                capability: routeCapabilities[request.route] ?? "service",
                payload: request.payload,
                timeoutMs: UInt64(request.timeoutMs)
            )
        } catch let error as ActrBindings.ActrError {
            if case .ConnectionNotReady = error {
                failReplies(for: connection.target)
                uploads.invalidate { $0.id == connection.id }
            }
            throw error
        }
    }

    func callUpload(_ request: RealmServiceCall, _ upload: RealmServiceCall.Upload) async throws -> Data {
        guard uploadsAllowed, uploadScope.isCurrent, !stopped,
              (1...300_000).contains(request.timeoutMs) else {
            throw RealmServiceError(message: "The Service upload is outside this tab's declared capabilities.")
        }
        if upload.action == .open {
            try validateUploadRPC(request)
            return try await openUpload(request)
        }
        guard let id = upload.id else { throw RealmServiceError(message: "Missing Service upload ID.") }
        if upload.action == .close {
            uploads.close(id, scope: uploadScope)
            return Data()
        }
        if upload.action == .send {
            guard let streamId = upload.streamId, RealmServiceEventSubscription.isValidStreamID(streamId),
                  let chunkSize = upload.chunkSize, (1...65_535).contains(chunkSize),
                  (upload.fileId != nil
                    ? request.payload.isEmpty
                    : request.payload.count <= Self.maxInlineUploadBytes) else {
                throw RealmServiceError(message: "Invalid Service upload file.")
            }
            let pin = try uploads.acquire(id, scope: uploadScope, sending: true)
            defer { uploads.release(id) }
            try await writeUpload(
                request, id: id, streamId: streamId, chunkSize: chunkSize, pin: pin, upload: upload
            )
            return Data()
        }
        try validateUploadRPC(request)
        let pin = try uploads.acquire(id, scope: uploadScope, sending: false)
        defer { uploads.release(id) }
        let response = try await uploadRPC(request, peer: pin.peer)
        guard uploads.isActive(id) else { throw CancellationError() }
        return response
    }

    private static let maxInlineUploadBytes = 7 * 1024 * 1024

    private func validateUploadRPC(_ request: RealmServiceCall) throws {
        guard routes.contains(request.route), request.payload.count <= 1_048_576 else {
            throw RealmServiceError(message: "The Service upload RPC is outside this tab's declared capabilities.")
        }
    }

    private func openUpload(_ request: RealmServiceCall) async throws -> Data {
        try uploads.reserve(request.id, route: request.route, scope: uploadScope)
        do {
            let generation = await eventPeers.activeGeneration()
            let peer = try await selectReplyConnection(eventGeneration: generation)
            try uploads.pin(request.id, peer: peer)
            let response = try await uploadRPC(request, peer: peer)
            guard uploads.isActive(request.id) else { throw CancellationError() }
            uploads.release(request.id)
            return response
        } catch {
            uploads.close(request.id, scope: uploadScope)
            throw error
        }
    }

    private func uploadRPC(_ request: RealmServiceCall, peer: RuntimeConnection) async throws -> Data {
        try await peer.call(
            route: request.route,
            capability: routeCapabilities[request.route] ?? "service",
            payload: request.payload,
            timeoutMs: UInt64(request.timeoutMs)
        )
    }

    private func writeUpload(
        _ request: RealmServiceCall, id: UUID, streamId: String, chunkSize: Int,
        pin: (peer: RuntimeConnection, route: String), upload: RealmServiceCall.Upload
    ) async throws {
        // One MainActor hop per send; the snapshot is a value type, so chunk
        // reads below run on the binding actor without per-chunk hops.
        let snapshot: GuestUploadSnapshot?
        if let fileId = upload.fileId {
            snapshot = try await GuestFileImportModule.uploadSnapshot(
                fileId: fileId, tabId: tabId, reloadKey: upload.reloadKey
            )
        } else {
            snapshot = nil
        }
        try await RealmServiceUploadDeadline.run(for: .milliseconds(request.timeoutMs)) {
            try await self.writeUploadChunks(
                request, id: id, streamId: streamId, chunkSize: chunkSize, pin: pin, snapshot: snapshot
            )
        }
    }

    private func writeUploadChunks(
        _ request: RealmServiceCall, id: UUID, streamId: String, chunkSize: Int,
        pin: (peer: RuntimeConnection, route: String), snapshot: GuestUploadSnapshot?
    ) async throws {
        let size = snapshot?.size ?? request.payload.count
        for (sequence, range) in RealmServiceUploadChunks.ranges(end: size, chunkSize: chunkSize) {
            try Task.checkCancellation()
            guard uploads.isActive(id) else { throw CancellationError() }
            let payload: Data
            if let snapshot {
                payload = try snapshot.read(offset: range.lowerBound, count: range.count)
            } else {
                payload = request.payload.subdata(in: range)
            }
            try Task.checkCancellation()
            guard uploads.isActive(id) else { throw CancellationError() }
            let chunk = ActrBindings.DataChunk(
                streamId: streamId, sequence: sequence, payload: payload,
                metadata: [], timestampMs: Int64(Date().timeIntervalSince1970 * 1_000)
            )
            if let session = pin.peer.session {
                try await session.sendDataChunk(
                    route: pin.route, capability: "host:service-stream.send", chunk: chunk,
                    payloadType: .streamReliable, timeoutMs: UInt64(request.timeoutMs)
                )
            } else {
                try await pin.peer.reference.sendDataChunk(
                    target: pin.peer.target, chunk: chunk, payloadType: .streamReliable
                )
            }
        }
        try Task.checkCancellation()
        guard uploads.isActive(id) else { throw CancellationError() }
    }

    func subscribe(events requestedEvents: [String], generation: UInt64) async throws {
        let requested = Set(requestedEvents)
        guard !stopped, !requested.isEmpty, requested.isSubset(of: events) else {
            throw RealmServiceError(message: "The Service event subscription is outside this tab's declared capabilities.")
        }
        let connection = try await readyConnection(resolveTargetForCall: !Self.actriumAttachEnabled)
        guard !stopped else { throw CancellationError() }
        try await eventPeers.select(
            generation: generation,
            reference: connection.reference,
            target: connection.target
        )
        guard !stopped else {
            await eventPeers.suspend(ifGeneration: generation)
            throw CancellationError()
        }
    }

    func suspendEvents(ifGeneration generation: UInt64) async {
        await eventPeers.suspend(ifGeneration: generation)
    }

    private func clearEventPeer() async {
        await eventPeers.clear()
    }

    func registerReplyStream(
        _ streamId: String,
        subscriptionId: UUID,
        deliver: @escaping @Sendable (ActrBindings.DataChunk) async -> Void,
        fail: @escaping @Sendable (RealmServiceFailure) async -> Void
    ) async throws {
        guard replyStreamsAllowed, !stopped,
              RealmServiceEventSubscription.isValidStreamID(streamId) else {
            throw RealmServiceError(message: "The Service DataStream cannot be registered.")
        }
        // An earlier failed native teardown still owns this ID. Retry it
        // before asking Rust to reserve the same ID again.
        if let old = replyStreams.first(where: { $0.value.streamId == streamId && $0.value.cancelled }) {
            try await finishReplyTeardown(old.key)
        }
        guard !stopped, !replyStreams.values.contains(where: { $0.streamId == streamId }) else {
            throw RealmServiceError(message: "The Service DataStream cannot be registered.")
        }
        replyStreams[subscriptionId] = ReplyStream(streamId: streamId, fail: fail)
        do {
            let connection = try await selectReplyConnection()
            try Task.checkCancellation()
            if replyStreams.values.contains(where: { $0.connection?.target == connection.target && $0.peerLost }) {
                throw RealmServiceError(message: "The previous Service reply stream is closing. Retry the registration.")
            }
            replyStreams[subscriptionId]?.connection = connection
            startReplyPeerMonitor(for: connection)
            let callback = RealmServiceDataChunkCallback(
                expectedSender: connection.target, onChunk: deliver, onFailure: fail
            )
            // Let the native call report its result even if the renderer
            // cancels while the registration is in flight.
            try await Task {
                try await connection.reference.registerServiceStream(
                    streamId: streamId, service: connection.target, callback: callback
                )
            }.value
            replyStreams[subscriptionId]?.registered = true
            if stopped || Task.isCancelled || replyStreams[subscriptionId]?.cancelled == true
                || replyStreams[subscriptionId]?.peerLost == true {
                throw CancellationError()
            }
        } catch {
            if replyStreams[subscriptionId]?.registered != true {
                replyStreams.removeValue(forKey: subscriptionId)
            }
            stopReplyPeerMonitorIfIdle()
            throw error
        }
    }

    func unregisterReplyStream(_ subscriptionId: UUID) async {
        guard replyStreams[subscriptionId] != nil else { return }
        replyStreams[subscriptionId]?.cancelled = true
        stopReplyPeerMonitorIfIdle()
        do {
            try await finishReplyTeardown(subscriptionId)
        } catch {
            NSLog("Could not unregister Service DataStream: %@", error.localizedDescription)
        }
    }

    private func finishReplyTeardown(_ subscriptionId: UUID) async throws {
        guard let stream = replyStreams[subscriptionId], stream.registered, !stream.tearingDown,
              let reference = stream.connection?.reference else { return }
        replyStreams[subscriptionId]?.tearingDown = true
        defer { replyStreams[subscriptionId]?.tearingDown = false }
        try await Task { try await reference.unregisterServiceStream(streamId: stream.streamId) }.value
        replyStreams.removeValue(forKey: subscriptionId)
    }

    private func startReplyPeerMonitor(for connection: RuntimeConnection) {
        guard replyPeerMonitor == nil else { return }
        // A reply can outlive all request traffic, and Relay can remain connected
        // to signaling after the selected Service goes away.
        replyPeerMonitor = Task { [weak self, serviceType] in
            var interval = 5
            let lost = await RealmServiceReplySelection.waitForPeerLoss(
                waitForCheck: {
                    try await Task.sleep(for: .seconds(interval))
                    interval = min(interval * 2, 30)
                },
                isPeerMissing: { try await Self.replyPeerIsMissing(connection, serviceType: serviceType) },
                onDiscoveryError: { error in
                    NSLog("Could not check Service DataStream peer availability: %@", error.localizedDescription)
                }
            )
            guard lost else { return }
            await self?.failReplies(for: connection.target)
        }
    }

    private static func replyPeerIsMissing(
        _ connection: RuntimeConnection, serviceType: ActrBindings.ActrType
    ) async throws -> Bool {
        let reference = connection.reference
        do {
            return try await reference.discoverService(serviceType: serviceType) != connection.target
        } catch ActrBindings.ActrError.NotFound {
            // The signaling server returns at most 64 ranked candidates.
            // When the result reaches that cap, absence is inconclusive.
            let limit: UInt32 = 64
            do {
                let candidates = try await reference.discover(targetType: serviceType, count: limit)
                return RealmServiceReplySelection.isPeerMissing(
                    connection.target, candidates: candidates, limit: Int(limit)
                )
            } catch ActrBindings.ActrError.NotFound {
                return true
            }
        }
    }

    private func stopReplyPeerMonitorIfIdle() {
        guard activeReplyConnection == nil else { return }
        replyPeerMonitor?.cancel()
        replyPeerMonitor = nil
    }

    private func failReplies(for target: ActrBindings.ActrId) {
        guard !Task.isCancelled, activeReplyConnection?.target == target else { return }
        let failure = RealmServiceFailure(code: "realm_service_peer_lost", message: "The Service for this reply stream is unavailable.")
        for (id, stream) in replyStreams where stream.connection?.target == target && !stream.cancelled && !stream.peerLost {
            replyStreams[id]?.peerLost = true
            Task { await stream.fail(failure) }
        }
        stopReplyPeerMonitorIfIdle()
    }

    private func selectReplyConnection(eventGeneration: UInt64? = nil) async throws -> RuntimeConnection {
        let connection = try await RealmServiceReplySelection.resolve(pinned: {
            guard let connection = activeReplyConnection, connection.session == nil else { return nil }
            return connection
        }) {
            try await readyConnection(resolveTargetForCall: true, eventGeneration: eventGeneration)
        }
        guard !stopped else { throw CancellationError() }
        return connection
    }

    /// Return a connection whose session is valid on the current verified
    /// channel. Actor reentrancy is serialized through one shared recovery
    /// task, so concurrent requests cannot Resume or re-Attach independently.
    private func readyConnection(
        resolveTargetForCall: Bool = false,
        eventGeneration: UInt64? = nil
    ) async throws -> RuntimeConnection {
        guard !stopped else { throw CancellationError() }
        if let recovery {
            if resolveTargetForCall && !recovery.discoversTarget {
                let id = recovery.id
                let recovered = try await Self.recoverCallAfterJoining(
                    recovery: recovery.task,
                    recover: { joined in
                        try await self.recoverJoinedCall(
                            joined: joined,
                            replacingRecovery: id,
                            eventGeneration: eventGeneration
                        )
                    },
                    restart: {
                        // A resume-only subscriber may have joined the
                        // offline old peer first. Its failure must not prevent
                        // this RPC from discovering and attaching a replacement.
                        if self.recovery?.id == id {
                            self.recovery = nil
                        }
                        return try await self.readyConnection(
                            resolveTargetForCall: true,
                            eventGeneration: eventGeneration
                        )
                    }
                )
                guard !stopped else { throw CancellationError() }
                return recovered
            }
            // Target-aware recovery already includes discovery and any fresh
            // Attach. Every RPC joins that same transition instead of racing
            // an exclusive lease with an independent retarget.
            return try await awaitRecovery(id: recovery.id, task: recovery.task)
        }
        let id = UUID()
        // Reserve the shared slot before connect() can suspend this actor.
        // Every reentrant caller then awaits this same Resume/re-Attach.
        let task = Task<RuntimeConnection, Error> {
            let connection = try await self.connect()
            if resolveTargetForCall {
                // Discover before touching the old session. If A is offline and
                // B is now the unique Service, resuming A first would surface a
                // transport error and hide the available replacement.
                let discovery = try await self.eventPeers.resolve(
                    ifGeneration: eventGeneration,
                    reference: connection.reference,
                    serviceType: self.serviceType
                )
                return try await Self.recoverDiscoveredConnection(
                    currentTarget: connection.target,
                    discoveredTarget: discovery.target,
                    retarget: { try await self.retarget(connection, to: discovery.target) },
                    resume: { try await self.resumeOrReattach(connection) },
                    commit: { recovered in
                        await self.eventPeers.commit(
                            discovery, reference: recovered.reference, target: recovered.target
                        )
                    }
                )
            }
            return try await self.resumeOrReattach(connection)
        }
        recovery = (id: id, task: task, discoversTarget: resolveTargetForCall)
        return try await awaitRecovery(id: id, task: task)
    }

    /// Upgrade one completed resume-only recovery to a shared target-aware
    /// transition. Publishing the new task before any suspension ensures that
    /// concurrent RPC waiters cannot independently Attach the replacement.
    private func recoverJoinedCall(
        joined: RuntimeConnection,
        replacingRecovery previousID: UUID,
        eventGeneration: UInt64?
    ) async throws -> RuntimeConnection {
        guard !stopped else { throw CancellationError() }
        if let recovery, recovery.id != previousID {
            return try await readyConnection(
                resolveTargetForCall: true,
                eventGeneration: eventGeneration
            )
        }
        // If the original owner has not published yet, the joined task may have
        // replaced an expired session with a fresh Attach to the same Actor.
        // Carry that result through the handoff instead of reading stale startup.
        let ownsRecoverySlot = recovery?.id == previousID
        let id = UUID()
        Self.publishJoinedRecovery(joined: joined, ownsRecoverySlot: ownsRecoverySlot) { connection in
            self.publishStartup(connection, id: id)
        }
        let task = Task<RuntimeConnection, Error> {
            // Once the owner has published, use the latest connection. Another
            // RPC may already have finished the replacement before this waiter.
            let connection = try await Self.joinedRecoveryConnection(
                joined: joined,
                ownsRecoverySlot: ownsRecoverySlot,
                connect: { try await self.connect() }
            )
            let discovery = try await self.eventPeers.resolve(
                ifGeneration: eventGeneration,
                reference: connection.reference,
                serviceType: self.serviceType
            )
            return try await Self.recoverDiscoveredConnection(
                currentTarget: connection.target,
                discoveredTarget: discovery.target,
                retarget: { try await self.retarget(connection, to: discovery.target) },
                resume: { connection },
                commit: { recovered in
                    await self.eventPeers.commit(
                        discovery, reference: recovered.reference, target: recovered.target
                    )
                }
            )
        }
        recovery = (id: id, task: task, discoversTarget: true)
        return try await awaitRecovery(id: id, task: task)
    }

    private func awaitRecovery(
        id: UUID,
        task: Task<RuntimeConnection, Error>
    ) async throws -> RuntimeConnection {
        do {
            let recovered = try await task.value
            guard !stopped else { throw CancellationError() }
            if recovery?.id == id {
                publishStartup(recovered, id: id)
                recovery = nil
            }
            return recovered
        } catch {
            task.cancel()
            if recovery?.id == id {
                recovery = nil
            }
            throw error
        }
    }

    private func publishStartup(_ connection: RuntimeConnection, id: UUID) {
        startup = (id, Task { connection })
        publishedRuntimeID.withLock { $0 = connection.id }
    }

    /// Internal for shared-recovery tests. The recovery closure must enter the
    /// binding's shared target-aware transition; waiters must never Discover
    /// and retarget independently after the same Resume completes.
    static func recoverCallAfterJoining<RecoveredConnection: Sendable>(
        recovery: Task<RecoveredConnection, Error>,
        recover: (RecoveredConnection) async throws -> RecoveredConnection,
        restart: () async throws -> RecoveredConnection
    ) async throws -> RecoveredConnection {
        let joined: RecoveredConnection
        do {
            joined = try await recovery.value
        } catch {
            return try await restart()
        }
        return try await recover(joined)
    }

    /// Publish a same-Actor re-Attach before the new recovery can suspend on
    /// Discovery. The old owner cannot overwrite it because the slot ID changes
    /// in the same actor turn.
    static func publishJoinedRecovery<RecoveredConnection>(
        joined: RecoveredConnection,
        ownsRecoverySlot: Bool,
        publish: (RecoveredConnection) -> Void
    ) {
        if ownsRecoverySlot {
            publish(joined)
        }
    }

    /// Internal for the same-Actor re-Attach handoff tests. While the waiter
    /// owns the old recovery slot, its joined result is newer than startup.
    static func joinedRecoveryConnection<RecoveredConnection>(
        joined: RecoveredConnection,
        ownsRecoverySlot: Bool,
        connect: () async throws -> RecoveredConnection
    ) async throws -> RecoveredConnection {
        if ownsRecoverySlot {
            return joined
        }
        return try await connect()
    }

    /// Internal for recovery-ordering tests. A changed discovery target must
    /// attach the replacement without first resuming the unreachable old peer.
    /// The event-routing commit runs only after that recovery has succeeded.
    static func recoverDiscoveredConnection<RecoveredConnection>(
        currentTarget: ActrBindings.ActrId,
        discoveredTarget: ActrBindings.ActrId,
        retarget: () async throws -> RecoveredConnection,
        resume: () async throws -> RecoveredConnection,
        commit: (RecoveredConnection) async -> Void = { _ in }
    ) async throws -> RecoveredConnection {
        let recovered: RecoveredConnection
        if discoveredTarget != currentTarget {
            recovered = try await retarget()
        } else {
            recovered = try await resume()
        }
        await commit(recovered)
        return recovered
    }

    static func requiresReattach(_ error: Error) -> Bool {
        let message = String(describing: error)
        return ["SessionExpired", "SessionEpochMismatch", "ChannelExpired"]
            .contains(where: { message.contains($0) })
    }

    private func resumeOrReattach(_ connection: RuntimeConnection) async throws -> RuntimeConnection {
        guard let session = connection.session else { return connection }
        do {
            try await session.resume()
            try Task.checkCancellation()
            guard !stopped else { throw CancellationError() }
            return connection
        } catch {
            guard Self.requiresReattach(error) else { throw error }
            try? await session.detach()
            let replacement = try await openConnection(using: connection.reference)
            do {
                try Task.checkCancellation()
                guard !stopped else { throw CancellationError() }
                return replacement
            } catch {
                try? await replacement.session?.detach()
                throw error
            }
        }
    }

    private func retarget(
        _ connection: RuntimeConnection,
        to target: ActrBindings.ActrId
    ) async throws -> RuntimeConnection {
        if let activeReplyConnection { return activeReplyConnection }
        try? await connection.session?.detach()
        guard !stopped else { throw CancellationError() }
        let replacement = try await openConnection(using: connection.reference, target: target)
        do {
            try Task.checkCancellation()
            guard !stopped else { throw CancellationError() }
            publishStartup(replacement, id: UUID())
            // A replacement supersedes a shared recovery that resumed the old
            // peer. Do not let that recovery's owner reinstall its stale result.
            recovery = nil
            return replacement
        } catch {
            try? await replacement.session?.detach()
            throw error
        }
    }

    /// Internal for the shutdown-race tests: a stopped binding must reject
    /// before it creates or reuses a startup task.
    func connect() async throws -> RuntimeConnection {
        // A caller may have been suspended on another actor when `stop()` ran.
        // Re-check on this actor before starting or reusing a startup task so
        // teardown can never resurrect a Realm node.
        guard !stopped else { throw CancellationError() }
        if let startup { return try await startup.task.value }
        let id = UUID()
        let task = Task {
            let membership = try RealmIdentityStore().membership(
                realm: connection.realm, providerId: connection.providerId, issuer: connection.issuerURL
            )
            try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: false)
            let configURL = directory.appendingPathComponent("actr.toml")
            try configuration.write(to: configURL, atomically: true, encoding: .utf8)
            let node = try await ActrBindings.ActrNode.newFromFrontWithMembershipAndEvents(
                configPath: configURL.path,
                frontArchive: front,
                serviceType: serviceType,
                membership: membership,
                events: Array(events).sorted(),
                listener: eventRelay
            )
            let configured = if Self.actriumAttachEnabled {
                try node.withActriumService(
                    config: serviceConfiguration, policies: ActriumServicePolicies.allowAll()
                )
            } else {
                node
            }
            let reference = try await configured.start()
            do {
                let connection = try await openConnection(using: reference)
                do {
                    try Task.checkCancellation()
                } catch {
                    try? await connection.session?.detach()
                    throw error
                }
                // Only publish if this startup is still the current one; a
                // stopped or superseded binding must not resurrect its ID.
                if self.startup?.id == id && !self.stopped {
                    self.publishedRuntimeID.withLock { $0 = connection.id }
                }
                return connection
            } catch {
                reference.shutdown()
                await reference.waitForShutdown()
                throw error
            }
        }
        startup = (id, task)
        do {
            return try await task.value
        } catch {
            if startup?.id == id {
                try? FileManager.default.removeItem(at: directory)
                startup = nil
            }
            throw error
        }
    }

    private func openConnection(
        using reference: ActrRefWrapper, target: ActrBindings.ActrId
    ) async throws -> RuntimeConnection {
        let session: ActrPeerSessionWrapper?
        if Self.actriumAttachEnabled {
            session = try await reference.attachActrium(service: target, params: attachParams)
        } else {
            try await reference.preparePeerRpc(target: target, timeoutMs: Self.peerPreparationTimeoutMs)
            session = nil
        }
        return RuntimeConnection(reference: reference, session: session, target: target)
    }

    /// Allow the selected Service time to become discoverable after startup.
    private func openConnection(using reference: ActrRefWrapper) async throws -> RuntimeConnection {
        let deadline = Date().addingTimeInterval(30)
        var lastError: Error?
        while Date() < deadline {
            try Task.checkCancellation()
            guard !stopped else { throw CancellationError() }
            do {
                let target = try await findService(using: reference)
                return try await openConnection(using: reference, target: target)
            } catch {
                lastError = error
            }
            try await Task.sleep(nanoseconds: 500_000_000)
        }
        if let lastError { throw lastError }
        throw RealmServiceError(message: "The Realm's selected Service is not online.")
    }

    private func findService(using reference: ActrRefWrapper) async throws -> ActrBindings.ActrId {
        // Every downloaded Front must discover the unique Service selected by
        // the verified Realm Profile rather than an arbitrary peer.
        try await reference.discoverService(serviceType: serviceType)
    }

    /// The Front node cannot host a useful Service, but the P2P session protocol
    /// is installed through the same Service config. It must be internally
    /// consistent, so reuse the verified Front declarations.
    private var serviceConfiguration: ActriumServiceConfig {
        ActriumServiceConfig(
            serviceActrId: "",
            allowedFrontActrTypes: [frontType],
            program: metadata.program,
            packageDigest: metadata.packageDigest,
            guestDigest: metadata.guestDigest,
            protocolFingerprint: metadata.protocolFingerprint,
            supportedRuntimes: [metadata.runtime],
            programCapabilities: metadata.programCapabilities,
            routes: metadata.routes,
            attachmentPolicy: .exclusive,
            leaseDurationSecs: 300,
            heartbeatIntervalSecs: 30,
            gracePeriodSecs: 60
        )
    }

    private var attachParams: ActriumAttachParams {
        ActriumAttachParams(
            program: metadata.program,
            packageDigest: metadata.packageDigest,
            guestDigest: metadata.guestDigest,
            protocolFingerprint: metadata.protocolFingerprint,
            runtime: metadata.runtime,
            requestedCapabilities: metadata.programCapabilities
        )
    }

    // MARK: - ACTR Discovery

    // The signaling route candidate response is capped at this size.
    private static let discoveryCandidateLimit: UInt32 = 64
    typealias DiscoveryLookup = @Sendable (ActrBindings.ActrType) async throws -> [ActrBindings.ActrId]
    typealias DiscoveryPublisher = @Sendable (
        RealmDiscoveryProgress, @escaping RealmDiscoveryValidation
    ) async throws -> Void

    struct DiscoveryConnection: Sendable {
        let front: ActrBindings.ActrId
        let service: ActrBindings.ActrId
        let kind: RealmDiscoveryConnection.Kind
        let prepareService: @Sendable (ActrBindings.ActrId) async throws -> Void
        let lookup: DiscoveryLookup
        let validate: RealmDiscoveryValidation
    }

    struct DiscoveryResult: Sendable {
        let snapshot: RealmDiscoverySnapshot
        let validate: RealmDiscoveryValidation
    }

    /// A discovery snapshot stays valid only while the runtime connection that
    /// produced it is still the one published for the tab. A business call can
    /// retarget to a different Service under the same Front, which changes only
    /// `RuntimeConnection.id`; comparing connection IDs rejects that stale
    /// snapshot with `RealmDiscoveryConnectionChanged`.
    static func validateDiscoveryConnection(publishedID: UUID?, connectionID: UUID) throws {
        guard publishedID == connectionID else { throw RealmDiscoveryConnectionChanged() }
    }

    func discover(publish: @escaping DiscoveryPublisher) async throws -> DiscoveryResult {
        guard !stopped else { throw CancellationError() }
        let snapshot = try await Self.discoverySnapshot(in: profile, publish: publish) {
            let connection = try await self.readyConnection()
            let reference = connection.reference
            let front = reference.actrId()
            return DiscoveryConnection(
                front: front, service: connection.target,
                kind: connection.session == nil ? .rpc : .attach,
                prepareService: { target in
                    // An attached session has already been verified by readyConnection().
                    if connection.session == nil {
                        try await reference.preparePeerRpc(target: target, timeoutMs: Self.peerPreparationTimeoutMs)
                    }
                },
                lookup: { type in
                    try await reference.discoverProfileCandidates(
                        targetType: type, count: Self.discoveryCandidateLimit
                    )
                },
                validate: { [publishedRuntimeID] in
                    // A retarget can switch Services under the same Front, so
                    // the Front identity alone is not enough: the snapshot is
                    // only valid while its original runtime connection is still
                    // the one published for this tab.
                    guard reference.actrId() == front else {
                        throw RealmDiscoveryConnectionChanged()
                    }
                    try Self.validateDiscoveryConnection(
                        publishedID: publishedRuntimeID.withLock { $0 }, connectionID: connection.id
                    )
                }
            )
        }
        guard !stopped else { throw CancellationError() }
        return snapshot
    }

    func getApplicationAssurance(
        in snapshot: RealmDiscoverySnapshot, validate: RealmDiscoveryValidation
    ) async throws -> ActrBindings.VerifierResponse {
        guard profile.verifier != nil else {
            return ActrBindings.VerifierResponse(valueJson: nil, unavailableCode: "VERIFIER_NOT_CONFIGURED")
        }
        guard let peers = snapshot.connection else { throw RealmDiscoveryConnectionChanged() }
        let connection = try await readyConnection()
        try validate()
        let response = await connection.reference.getApplicationAssurance(
            frontId: peers.frontId, serviceId: peers.serviceId,
            dependencyIds: snapshot.instances.flatMap(\.actrIds)
        )
        try validate()
        return response
    }

    func getActrAssuranceDetail(
        in snapshot: RealmDiscoverySnapshot, actrId: String, digest: String, validate: RealmDiscoveryValidation
    ) async throws -> ActrBindings.VerifierResponse {
        guard let front = snapshot.connection?.frontId else { throw RealmDiscoveryConnectionChanged() }
        let connection = try await readyConnection()
        try validate()
        let response = await connection.reference.getActrAssuranceDetail(
            frontId: front, actrId: actrId, expectedStateDigest: digest
        )
        try validate()
        return response
    }

    static func discoverySnapshot(
        in profile: AppProfileInfo, publish: @escaping DiscoveryPublisher,
        connect: () async throws -> DiscoveryConnection
    ) async throws -> DiscoveryResult {
        let packages = profile.packages.map { package in
            RealmDiscoveryPackage(
                reference: package.reference, actrType: package.actrType,
                dependencies: package.dependencies.map { .init(alias: $0.alias, targetPackage: $0.targetPackage) }
            )
        }
        try await publish(.profile(RealmDiscoverySnapshot(
            realm: profile.realmName, frontPackage: profile.frontPackage, primaryPackage: profile.primaryPackage,
            packages: packages
        )), {})
        let connection = try await connect()
        try await connection.prepareService(connection.service)
        try connection.validate()
        let peers = RealmDiscoveryConnection(
            frontId: renderActrId(connection.front), serviceId: renderActrId(connection.service), kind: connection.kind
        )
        try await publish(.connected(peers), connection.validate)
        let instances = try await discoverInstances(
            packages, realm: profile.realmName, publish: publish, validate: connection.validate, lookup: connection.lookup
        )
        try connection.validate()
        let snapshot = RealmDiscoverySnapshot(
            realm: profile.realmName, frontPackage: profile.frontPackage, primaryPackage: profile.primaryPackage,
            packages: packages, connection: peers, instances: instances
        )
        return DiscoveryResult(snapshot: snapshot, validate: connection.validate)
    }

    private static func discoverInstances(
        _ packages: [RealmDiscoveryPackage], realm: String, publish: @escaping DiscoveryPublisher,
        validate: @escaping RealmDiscoveryValidation, lookup: @escaping DiscoveryLookup
    ) async throws -> [RealmDiscoveryInstances] {
        try await withThrowingTaskGroup(of: RealmDiscoveryInstances.self) { group in
            for actrType in Set(packages.map(\.actrType)) {
                group.addTask {
                    do {
                        let parts = try ActriumCore.parseActrType(raw: actrType)
                        let type = ActrBindings.ActrType(publisher: parts.publisher, name: parts.name, version: parts.version)
                        let ids = try await lookup(type)
                        return RealmDiscoveryInstances(
                            actrType: actrType,
                            actrIds: Set(ids.filter { $0.realm == realm }.map(renderActrId)).sorted(),
                            limitReached: ids.count >= Int(discoveryCandidateLimit)
                        )
                    } catch ActrBindings.ActrError.NotFound(_) {
                        return RealmDiscoveryInstances(actrType: actrType, actrIds: [])
                    } catch {
                        try Task.checkCancellation()
                        return RealmDiscoveryInstances(
                            actrType: actrType, actrIds: [], errorMessage: error.localizedDescription
                        )
                    }
                }
            }
            var results: [RealmDiscoveryInstances] = []
            for try await result in group {
                try validate()
                try await publish(.instances(result), validate)
                results.append(result)
            }
            return results.sorted { $0.actrType < $1.actrType }
        }
    }

    private static func renderActrId(_ id: ActrBindings.ActrId) -> String {
        "\(String(id.serialNumber, radix: 16)).\(id.realm)"
    }

    func stop() async {
        stopped = true
        publishedRuntimeID.withLock { $0 = nil }
        uploads.removeAll()
        uploadScope.invalidate()
        replyPeerMonitor?.cancel()
        replyPeerMonitor = nil
        for id in Array(replyStreams.keys) {
            await unregisterReplyStream(id)
        }
        await clearEventPeer()
        let startup = self.startup
        let recovery = self.recovery
        self.recovery = nil
        startup?.task.cancel()
        recovery?.task.cancel()

        var base: RuntimeConnection?
        if let startup {
            base = try? await startup.task.value
        }
        var recovered: RuntimeConnection?
        if let recovery {
            recovered = try? await recovery.task.value
        }
        // A completed recovery owns the newest session; its reference is the
        // same runtime as the original startup connection.
        let connection = recovered ?? base

        if let connection {
            try? await connection.session?.detach()
            connection.reference.shutdown()
            await connection.reference.waitForShutdown()
        }
        self.startup = nil
        try? FileManager.default.removeItem(at: directory)
    }
}
