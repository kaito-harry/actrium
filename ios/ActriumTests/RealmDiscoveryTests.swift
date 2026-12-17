import XCTest
@testable import Actrium

/// Locks the iOS ACTR Discovery surface: system-tab routing plus the DTO
/// contract the React Native Discovery page decodes. Full graph discovery runs
/// against a live Realm and is covered by manual verification instead.
@MainActor
final class RealmDiscoveryTests: XCTestCase {

    // MARK: - Routing

    func testActrDiscoveryAboutURLParses() {
        XCTAssertEqual(SystemTabType.from(input: "about:actr-discovery"), .actrDiscovery)
        XCTAssertEqual(SystemTabType.from(input: "  ABOUT:ACTR-Discovery\n"), .actrDiscovery)
        XCTAssertEqual(SystemTabType.actrDiscovery.aboutURL.absoluteString, "about:actr-discovery")
        XCTAssertTrue(SystemTabType.actrDiscovery.isTabBacked)
        XCTAssertEqual(SystemTabType.actrDiscovery.title, "ACTR Discovery")
    }

    // MARK: - Bridge

    func testDiscoveryRequiresTheDiscoverySystemTab() async throws {
        let registry = RealmServiceBindings()
        let tabId = UUID()
        registry.openTabs = { [Tab(id: tabId, title: "Not discovery")] }

        let reply = try await registry.discoveryReply(
            for: RealmDiscoveryRequest(id: UUID(), operation: .listTabs), from: tabId
        ) { _ in }

        guard case .failure(let failure) = reply.payload else {
            return XCTFail("Expected a failure payload for a non-discovery tab")
        }
        XCTAssertTrue(failure.message.contains("ACTR Discovery"))
    }

    func testListTabsDropsTabsWithoutARealmBinding() async throws {
        let registry = RealmServiceBindings()
        let discoveryTabId = UUID()
        let unboundTabId = UUID()
        registry.openTabs = {
            [
                Tab(id: discoveryTabId, title: "Discovery", systemTabType: .actrDiscovery),
                Tab(id: unboundTabId, title: "Realm without a binding"),
            ]
        }

        let reply = try await registry.discoveryReply(
            for: RealmDiscoveryRequest(id: UUID(), operation: .listTabs), from: discoveryTabId
        ) { _ in }

        guard case .tabs(let tabs) = reply.payload else {
            return XCTFail("Expected a tabs payload")
        }
        XCTAssertTrue(tabs.isEmpty)
    }

    /// A retarget can switch Services under the same Front; only the runtime
    /// connection ID changes, so the old snapshot must be rejected for assurance.
    func testStaleSnapshotRejectedWhenServiceRetargetsUnderSameFront() {
        let snapshotConnection = UUID()
        XCTAssertNoThrow(try RealmServiceBinding.validateDiscoveryConnection(
            publishedID: snapshotConnection, connectionID: snapshotConnection
        ))

        let retargetedConnection = UUID()
        XCTAssertThrowsError(try RealmServiceBinding.validateDiscoveryConnection(
            publishedID: retargetedConnection, connectionID: snapshotConnection
        )) { error in
            XCTAssertTrue(error is RealmDiscoveryConnectionChanged)
        }

        // A stopped binding clears the published ID and rejects every snapshot.
        XCTAssertThrowsError(try RealmServiceBinding.validateDiscoveryConnection(
            publishedID: nil, connectionID: snapshotConnection
        ))
    }

    func testSourceInvalidationThrowsConnectionChanged() {
        let registry = RealmServiceBindings()
        let discoveryTabId = UUID()
        let sourceTabId = UUID()
        registry.openTabs = {
            [
                Tab(id: discoveryTabId, title: "Discovery", systemTabType: .actrDiscovery),
                Tab(id: sourceTabId, title: "Source"),
            ]
        }
        XCTAssertNoThrow(try registry.validateDiscoverySourceTabs(
            sourceTabId: sourceTabId, discoveryTabId: discoveryTabId
        ))

        // The source tab closes after the first connection update.
        registry.openTabs = { [Tab(id: discoveryTabId, title: "Discovery", systemTabType: .actrDiscovery)] }
        XCTAssertThrowsError(try registry.validateDiscoverySourceTabs(
            sourceTabId: sourceTabId, discoveryTabId: discoveryTabId
        )) { error in
            XCTAssertTrue(error is RealmDiscoveryConnectionChanged)
        }
    }

    /// The consumer must re-run the connection validator before delivering a
    /// progress update, so a Service switch between producing and consuming the
    /// update can never emit stale data to the page.
    func testStaleProgressUpdateIsNeverEmitted() async {
        var emitted: [RealmDiscoveryProgress] = []
        let update = RealmDiscoveryProgress.instances(
            RealmDiscoveryInstances(actrType: "type", actrIds: ["actr"])
        )

        do {
            try await RealmServiceBindings.publishDiscoveryUpdate(
                update, validate: { throw RealmDiscoveryConnectionChanged() }
            ) { emitted.append($0) }
            XCTFail("Expected the stale update to be rejected")
        } catch {
            XCTAssertTrue(error is RealmDiscoveryConnectionChanged)
        }
        XCTAssertTrue(emitted.isEmpty)
    }

    // MARK: - DTO contract

    private let encoder: JSONEncoder = {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.withoutEscapingSlashes]
        return encoder
    }()

    func testSnapshotRoundTrip() throws {
        let snapshot = RealmDiscoverySnapshot(
            realm: "acme@example.com",
            frontPackage: "front/reference",
            primaryPackage: "primary/reference",
            packages: [
                RealmDiscoveryPackage(
                    reference: "pkg/reference",
                    actrType: "pub/app@1.0.0",
                    dependencies: [RealmDiscoveryDependency(alias: "db", targetPackage: "db/pkg")]
                )
            ],
            connection: RealmDiscoveryConnection(frontId: "ff.acme@example.com", serviceId: "01.acme@example.com", kind: .rpc),
            instances: [RealmDiscoveryInstances(actrType: "pub/app@1.0.0", actrIds: ["01.acme@example.com"], limitReached: true)],
            discoveryId: UUID()
        )

        let decoded = try JSONDecoder().decode(
            RealmDiscoverySnapshot.self, from: encoder.encode(snapshot)
        )
        XCTAssertEqual(decoded, snapshot)
    }

    func testConnectionAndInstancesRoundTrip() throws {
        let connection = RealmDiscoveryConnection(frontId: "aa.r", serviceId: "bb.r", kind: .attach)
        XCTAssertEqual(
            try JSONDecoder().decode(RealmDiscoveryConnection.self, from: encoder.encode(connection)),
            connection
        )

        let instances = RealmDiscoveryInstances(
            actrType: "pub/app@1.0.0", actrIds: ["bb.r"], limitReached: false, errorMessage: "boom"
        )
        XCTAssertEqual(
            try JSONDecoder().decode(RealmDiscoveryInstances.self, from: encoder.encode(instances)),
            instances
        )
    }

    func testAssuranceReviewRoundTrip() throws {
        let scope = RealmDiscoveryAssuranceScope(
            tabId: UUID(), sourceTabId: UUID(), sourceBindingId: UUID(), discoveryId: UUID()
        )
        let review = RealmDiscoveryAssuranceReview(
            source: scope,
            reviewId: UUID(),
            application: RealmDiscoveryApplicationHealth(unavailableCode: "VERIFIER_NOT_CONFIGURED"),
            rows: [
                RealmDiscoveryActrHealth(
                    actrId: "01.acme@example.com",
                    stateDigestHex: "abc123",
                    status: "VERIFIED",
                    findings: [RealmDiscoveryAssuranceFinding(code: "policy", result: "pass", capabilityId: nil)],
                    unavailableCode: nil,
                    validUntilMs: 1_000
                )
            ]
        )

        let decoded = try JSONDecoder().decode(
            RealmDiscoveryAssuranceReview.self, from: encoder.encode(review)
        )
        XCTAssertEqual(decoded.source, review.source)
        XCTAssertEqual(decoded.reviewId, review.reviewId)
        XCTAssertEqual(decoded.application?.status, "UNVERIFIED")
        XCTAssertEqual(decoded.rows.count, 1)
        XCTAssertEqual(decoded.rows.first?.status, "VERIFIED")
    }

    func testAssuranceDetailRoundTrip() throws {
        let detail = RealmDiscoveryAssuranceDetail(
            reviewId: UUID(),
            evidence: RealmDiscoveryAssuranceEvidence(
                actrId: "01.acme@example.com",
                stateDigestHex: "abc123",
                verifierUrl: "https://verifier.example",
                expiresAtMs: 42,
                findings: [RealmDiscoveryAssuranceFinding(code: "policy", result: "pass", capabilityId: "net")],
                workloadProfile: "profile",
                workloadVersion: "1",
                requestedCapabilities: [.init(id: "net", optional: true)],
                components: ["component"]
            )
        )

        let decoded = try JSONDecoder().decode(
            RealmDiscoveryAssuranceDetail.self, from: encoder.encode(detail)
        )
        XCTAssertEqual(decoded.reviewId, detail.reviewId)
        XCTAssertEqual(decoded.evidence.actrId, detail.evidence.actrId)
        XCTAssertEqual(decoded.evidence.requestedCapabilities.first?.id, "net")
    }

    func testFailurePayloadRoundTrip() throws {
        let reply = RealmDiscoveryReply(
            id: UUID(),
            payload: .failure(RealmServiceFailure(code: "discovery_service_changed", message: "changed"))
        )
        let decoded = try JSONDecoder().decode(RealmDiscoveryReply.self, from: encoder.encode(reply))
        XCTAssertEqual(decoded.id, reply.id)
        guard case .failure(let failure) = decoded.payload else {
            return XCTFail("Expected a failure payload")
        }
        XCTAssertEqual(failure.code, "discovery_service_changed")
        XCTAssertEqual(failure.message, "changed")
    }
}
