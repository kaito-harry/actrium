import Foundation

/// iOS port of the macOS ACTR Discovery DTOs
/// (`packages/actrium-platform/apple/ActriumIPC/Sources/ActriumIPC/RealmDiscovery.swift`).
/// The macOS types live in an Apple-IPC package that only builds for macOS, so
/// the iOS shell keeps an in-module copy. The wire shape is identical: the
/// React Native Discovery page consumes these through the `RealmService`
/// bridge without knowing which platform produced them.

struct RealmDiscoveryRequest: Codable, Sendable {
    static let requestEvent = "com.actrium.realmDiscovery.request"
    static let responseEvent = "com.actrium.realmDiscovery.response"
    static let timeout: TimeInterval = 30
    static let graphTimeout: TimeInterval = 60
    static let assuranceTimeout: TimeInterval = 9

    enum Operation: Codable, Sendable {
        case listTabs
        case discover(sourceTabId: UUID, sourceBindingId: UUID)
        case getApplicationAssurance(scope: RealmDiscoveryAssuranceScope)
        case queryActrAssuranceDetail(
            scope: RealmDiscoveryAssuranceScope, reviewId: UUID, actrId: String, expectedStateDigestHex: String
        )
    }

    let id: UUID
    let operation: Operation

    init(id: UUID, operation: Operation) {
        self.id = id
        self.operation = operation
    }
}

struct RealmDiscoveryTab: Codable, Sendable {
    let tabId: UUID
    let bindingId: UUID
    let title: String
    let realm: String

    init(tabId: UUID, bindingId: UUID, title: String, realm: String) {
        self.tabId = tabId
        self.bindingId = bindingId
        self.title = title
        self.realm = realm
    }
}

struct RealmDiscoverySnapshot: Codable, Equatable, Sendable {
    let realm: String
    let frontPackage: String
    let primaryPackage: String
    let packages: [RealmDiscoveryPackage]
    let connection: RealmDiscoveryConnection?
    let instances: [RealmDiscoveryInstances]
    let discoveryId: UUID?

    init(
        realm: String, frontPackage: String, primaryPackage: String, packages: [RealmDiscoveryPackage],
        connection: RealmDiscoveryConnection? = nil, instances: [RealmDiscoveryInstances] = [],
        discoveryId: UUID? = nil
    ) {
        self.realm = realm
        self.frontPackage = frontPackage
        self.primaryPackage = primaryPackage
        self.packages = packages
        self.connection = connection
        self.instances = instances
        self.discoveryId = discoveryId
    }
}

struct RealmDiscoveryPackage: Codable, Equatable, Sendable {
    let reference: String
    let actrType: String
    let dependencies: [RealmDiscoveryDependency]

    init(reference: String, actrType: String, dependencies: [RealmDiscoveryDependency]) {
        self.reference = reference
        self.actrType = actrType
        self.dependencies = dependencies
    }
}

struct RealmDiscoveryDependency: Codable, Equatable, Sendable {
    let alias: String
    let targetPackage: String

    init(alias: String, targetPackage: String) {
        self.alias = alias
        self.targetPackage = targetPackage
    }
}

struct RealmDiscoveryInstances: Codable, Equatable, Sendable {
    let actrType: String
    let actrIds: [String]
    let limitReached: Bool
    let errorMessage: String?

    init(actrType: String, actrIds: [String], limitReached: Bool = false, errorMessage: String? = nil) {
        self.actrType = actrType
        self.actrIds = actrIds
        self.limitReached = limitReached
        self.errorMessage = errorMessage
    }
}

struct RealmDiscoveryConnection: Codable, Equatable, Sendable {
    enum Kind: String, Codable, Sendable {
        case attach
        case rpc
    }

    let frontId: String
    let serviceId: String
    let kind: Kind

    init(frontId: String, serviceId: String, kind: Kind) {
        self.frontId = frontId
        self.serviceId = serviceId
        self.kind = kind
    }
}

enum RealmDiscoveryProgress: Codable, Equatable, Sendable {
    case profile(RealmDiscoverySnapshot)
    case connected(RealmDiscoveryConnection)
    case instances(RealmDiscoveryInstances)
}

struct RealmDiscoveryReply: Codable, Sendable {
    enum Payload: Codable, Sendable {
        case tabs([RealmDiscoveryTab])
        case progress(RealmDiscoveryProgress)
        case snapshot(RealmDiscoverySnapshot)
        case assurance(RealmDiscoveryAssuranceReview)
        case assuranceDetail(RealmDiscoveryAssuranceDetail)
        case failure(RealmServiceFailure)
    }

    let id: UUID
    let payload: Payload

    init(id: UUID, payload: Payload) {
        self.id = id
        self.payload = payload
    }
}

struct RealmDiscoveryAssuranceScope: Codable, Equatable, Sendable {
    let tabId: UUID
    let sourceTabId: UUID
    let sourceBindingId: UUID
    let discoveryId: UUID

    init(tabId: UUID, sourceTabId: UUID, sourceBindingId: UUID, discoveryId: UUID) {
        self.tabId = tabId
        self.sourceTabId = sourceTabId
        self.sourceBindingId = sourceBindingId
        self.discoveryId = discoveryId
    }
}

struct RealmDiscoveryAssuranceFinding: Codable, Sendable {
    let code: String
    let result: String
    let capabilityId: String?
}

struct RealmDiscoveryApplicationHealth: Codable, Sendable {
    let status: String
    let unavailableCode: String?
    let validUntilMs: UInt64?

    init(unavailableCode: String) {
        self.status = "UNVERIFIED"
        self.unavailableCode = unavailableCode
        self.validUntilMs = nil
    }
}

struct RealmDiscoveryActrHealth: Codable, Sendable {
    let actrId: String
    let stateDigestHex: String?
    let status: String
    let findings: [RealmDiscoveryAssuranceFinding]
    let unavailableCode: String?
    let validUntilMs: UInt64?
}

struct RealmDiscoveryAssuranceReview: Codable, Sendable {
    let source: RealmDiscoveryAssuranceScope
    let reviewId: UUID
    let application: RealmDiscoveryApplicationHealth?
    let rows: [RealmDiscoveryActrHealth]

    init(
        source: RealmDiscoveryAssuranceScope, reviewId: UUID,
        application: RealmDiscoveryApplicationHealth?, rows: [RealmDiscoveryActrHealth]
    ) {
        self.source = source
        self.reviewId = reviewId
        self.application = application
        self.rows = rows
    }
}

struct RealmDiscoveryAssuranceEvidence: Codable, Sendable {
    struct Capability: Codable, Sendable {
        let id: String
        let optional: Bool
    }
    let actrId: String
    let stateDigestHex: String
    let verifierUrl: String
    let expiresAtMs: UInt64
    let findings: [RealmDiscoveryAssuranceFinding]
    let workloadProfile: String
    let workloadVersion: String?
    let requestedCapabilities: [Capability]
    let components: [String]
}

struct RealmDiscoveryAssuranceDetail: Codable, Sendable {
    let reviewId: UUID
    let evidence: RealmDiscoveryAssuranceEvidence

    init(reviewId: UUID, evidence: RealmDiscoveryAssuranceEvidence) {
        self.reviewId = reviewId
        self.evidence = evidence
    }
}
