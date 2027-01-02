import Foundation
import CryptoKit
import Combine
import UserNotifications
import Security

struct SereinUser: Decodable, Identifiable {
    let id: String
    let username: String
    let email: String
    let display_name: String
    let email_verified: Bool
}
struct SereinDevice: Decodable, Identifiable {
    let id: String
    let name: String
    var created_at: String?
    var last_seen_at: String?
    var current: Bool?
    var online: Bool?
    /// Published platform ("ios", "android", "web"); drives the call audio profile rule.
    var platform: String?
}
struct SereinContact: Decodable, Identifiable {
    var id: String { user_id }
    let user_id: String
    let username: String
    let display_name: String
    let email_verified: Bool
    let online: Bool
    let presence_visible: Bool?
    let last_seen_at: String?
    let devices: [SereinDevice]
    let connected_at: String?
    let deleted: Bool?
    let deleted_at: String?
    var blocked: Bool?
    var history_only: Bool?
    var isDeleted: Bool { deleted == true }
    var isReadOnly: Bool { isDeleted || blocked == true || history_only == true }
    init(user_id:String,username:String,display_name:String,email_verified:Bool=false,online:Bool=false,presence_visible:Bool?=false,last_seen_at:String?=nil,devices:[SereinDevice]=[],connected_at:String?=nil,deleted:Bool?=nil,deleted_at:String?=nil,blocked:Bool?=nil,history_only:Bool?=nil) {
        self.user_id=user_id;self.username=username;self.display_name=display_name;self.email_verified=email_verified;self.online=online;self.presence_visible=presence_visible;self.last_seen_at=last_seen_at;self.devices=devices;self.connected_at=connected_at;self.deleted=deleted;self.deleted_at=deleted_at;self.blocked=blocked;self.history_only=history_only
    }
}
struct SereinContactRequest: Decodable, Identifiable {
    let id: String
    let username: String
    let display_name: String
    let created_at: String
    let direction: String
}
struct SereinContactLookup: Decodable, Identifiable {
    var id: String { user_id }
    let user_id: String
    let username: String
    let display_name: String
    let relationship: String
    let request_id: String?
    let can_request: Bool
    let online: Bool
    let presence_visible: Bool
}
private struct SereinContactLookupEnvelope: Decodable { let result: SereinContactLookup?; let message: String? }
struct SereinBlock: Decodable, Identifiable {
    var id: String { user_id }
    let user_id: String
    let username: String
    let display_name: String
    let created_at: String
}
private struct SereinAccountReply: Decodable { let user: SereinUser; let device: SereinDevice }
private struct SereinAuthReply: Decodable { let account: SereinAccountReply }
private struct SereinVerificationMeta: Decodable { let required: Bool?; let verified: Bool?; let email: String?; let purpose: String? }
private struct SereinErrorReply: Decodable { let error: String; let verification: SereinVerificationMeta?; let retry_after_seconds: Int? }
private struct SereinMessageReply: Decodable { let message: String; let retry_after_seconds: Int? }
private struct SereinRefreshResponse: Sendable { let data: Data?; let error: String? }

private final class SereinNoRedirectDelegate: NSObject, URLSessionTaskDelegate {
    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse, newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void) {
        completionHandler(nil)
    }
}

private enum SereinServerIdentityStore {
    private static let service = "io.serein.chat.server-identity.v1"
    static func load(origin: String) throws -> Data? {
        let query: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service, kSecAttrAccount as String: origin, kSecReturnData as String: true, kSecMatchLimit as String: kSecMatchLimitOne]
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let data = result as? Data, data.count == 94 else { throw NSError(domain: "SereinServerIdentity", code: Int(status), userInfo: [NSLocalizedDescriptionKey: "Stored server identity pin is unavailable or malformed."]) }
        return data
    }
    static func all() throws -> [(String, Data)] {
        let query: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service, kSecReturnAttributes as String: true, kSecReturnData as String: true, kSecMatchLimit as String: kSecMatchLimitAll]
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound { return [] }
        guard status == errSecSuccess, let items = result as? [[String: Any]] else { throw NSError(domain: "SereinServerIdentity", code: Int(status), userInfo: [NSLocalizedDescriptionKey: "Could not enumerate protected server identity pins."]) }
        return try items.map { item in
            guard let origin = item[kSecAttrAccount as String] as? String, let pin = item[kSecValueData as String] as? Data, pin.count == 94 else { throw NSError(domain: "SereinServerIdentity", code: 2, userInfo: [NSLocalizedDescriptionKey: "A stored server identity pin is malformed."]) }
            return (origin, pin)
        }
    }
    static func save(origin: String, pin: Data) throws {
        guard pin.count == 94 else { throw NSError(domain: "SereinServerIdentity", code: 3, userInfo: [NSLocalizedDescriptionKey: "Server identity pin length is invalid."]) }
        let query: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service, kSecAttrAccount as String: origin]
        let attributes: [String: Any] = [kSecValueData as String: pin]
        let status = SecItemUpdate(query as CFDictionary, attributes as CFDictionary)
        if status == errSecItemNotFound {
            var item = query; attributes.forEach { item[$0.key] = $0.value }; item[kSecAttrAccessible as String] = kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
            let inserted = SecItemAdd(item as CFDictionary, nil)
            guard inserted == errSecSuccess else { throw NSError(domain: "SereinServerIdentity", code: Int(inserted), userInfo: [NSLocalizedDescriptionKey: "Could not store protected server identity pin."]) }
        } else if status != errSecSuccess { throw NSError(domain: "SereinServerIdentity", code: Int(status), userInfo: [NSLocalizedDescriptionKey: "Could not update protected server identity pin."]) }
    }
}

private final class SereinNotificationDelegate: NSObject, UNUserNotificationCenterDelegate {
    static let shared = SereinNotificationDelegate()
    func userNotificationCenter(_ center: UNUserNotificationCenter, willPresent notification: UNNotification, withCompletionHandler completionHandler: @escaping (UNNotificationPresentationOptions) -> Void) {
        completionHandler([.banner, .sound, .badge])
    }
}

@MainActor final class SereinAPI: ObservableObject {
    @Published var verificationRequired = false
    @Published var verificationIdentity = ""
    @Published var verificationEmail = ""
    @Published var verificationPurpose = "email"
    private var pendingLoginIdentity = ""
    private var pendingLoginPassword = ""
    @Published var user: SereinUser?
    @Published var currentDevice: SereinDevice?
    @Published var contacts: [SereinContact] = []
    @Published var contactRequests: [SereinContactRequest] = []
    @Published var blocks: [SereinBlock] = []
    @Published var devices: [SereinDevice] = []
    @Published var deviceSessionsError: String?
    @Published var presenceVisibility = "contacts"
    @Published var allowContactRequests = true
    @Published var discoverableByEmail = false
    @Published var theme = "system"
    @Published var fontScale = "system"
    @Published var reduceMotion = false
    @Published var notifications = false
    @Published var busy = false
    @Published var startupReady = false
    @Published var errorMessage: String?
    @Published var statusMessage: String?
    @Published var sessionRestoreAvailable = false
    @Published var sessionRestoreInProgress = false
    @Published var connectionStatus = "Not checked"
    @Published var connectionDetails = ""
    @Published var connectionTestedOrigin = ""
    @Published var apiBase: String {
        didSet { UserDefaults.standard.set(apiBase, forKey: "serein.api-base") }
    }
    private let session: URLSession
    private let defaults = UserDefaults.standard
    private var verifiedServerIdentityAt: [String: Date] = [:]
    var signedIn: Bool { user != nil }

    init() {
        apiBase = UserDefaults.standard.string(forKey: "serein.api-base") ?? "https://api.example.invalid"
        UNUserNotificationCenter.current().delegate = SereinNotificationDelegate.shared
        let config = URLSessionConfiguration.default
        config.httpCookieStorage = HTTPCookieStorage.shared
        config.httpShouldSetCookies = true
        config.httpCookieAcceptPolicy = .always
        let redirectDelegate = SereinNoRedirectDelegate()
        session = URLSession(configuration: config, delegate: redirectDelegate, delegateQueue: nil)
        let hasSavedSession = URL(string: apiBase).flatMap { origin in
            HTTPCookieStorage.shared.cookies(for: origin)?.contains(where: { $0.name == "serein_session" })
        } ?? false
        startupReady = !hasSavedSession
        sessionRestoreAvailable = hasSavedSession
        if defaults.string(forKey: "serein.device-id") == nil {
            defaults.set(UUID().uuidString.lowercased(), forKey: "serein.device-id")
        }
        Task { await restoreSession() }
    }

    private func normalizedServerOrigin(_ value: String) throws -> String {
        guard let components = URLComponents(string: value.trimmingCharacters(in: .whitespacesAndNewlines)),
              components.scheme?.lowercased() == "https", let host = components.host, !host.isEmpty,
              components.user == nil, components.password == nil, components.path.isEmpty || components.path == "/",
              components.query == nil, components.fragment == nil else {
            throw NSError(domain: "SereinConnection", code: 1, userInfo: [NSLocalizedDescriptionKey: "Use an HTTPS server origin without a path, credentials, or query values."])
        }
        var origin = "https://\(host)"
        if let port = components.port { origin += ":\(port)" }
        return origin
    }
    private func verifyServerIdentity(_ origin: String) async throws {
        if let verified = verifiedServerIdentityAt[origin], Date().timeIntervalSince(verified) < 30 { return }
        guard let root = URL(string: origin), root.scheme?.lowercased() == "https" else { throw NSError(domain: "SereinServerIdentity", code: 1, userInfo: [NSLocalizedDescriptionKey: "First-contact server identity requires platform-validated HTTPS."]) }
        var configuration = URLSessionConfiguration.ephemeral
        configuration.httpCookieStorage = nil; configuration.httpShouldSetCookies = false; configuration.urlCredentialStorage = nil
        let identitySession = URLSession(configuration: configuration, delegate: SereinNoRedirectDelegate(), delegateQueue: nil)
        defer { identitySession.finishTasksAndInvalidate() }
        func exchange(_ method: String, _ body: [String: Any]? = nil) async throws -> [String: Any] {
            let url = URL(string: "/.well-known/serein/server-identity", relativeTo: root)!
            var request = URLRequest(url: url); request.httpMethod = method; request.timeoutInterval = 10; request.cachePolicy = .reloadIgnoringLocalCacheData
            request.setValue("application/json", forHTTPHeaderField: "Accept"); request.setValue("no-store", forHTTPHeaderField: "Cache-Control")
            if let body { request.setValue("application/json", forHTTPHeaderField: "Content-Type"); request.httpBody = try JSONSerialization.data(withJSONObject: body) }
            let (data, response) = try await identitySession.data(for: request)
            guard data.count <= 4096, let http = response as? HTTPURLResponse, http.statusCode == 200, let object = try JSONSerialization.jsonObject(with: data) as? [String: Any] else { throw NSError(domain: "SereinServerIdentity", code: 2, userInfo: [NSLocalizedDescriptionKey: "Server identity endpoint returned an invalid response."]) }
            return object
        }
        func decodeCanonical(_ value: String, maximum: Int) throws -> Data {
            guard !value.isEmpty, value.count <= maximum * 2, value.range(of: "^[A-Za-z0-9_-]+$", options: .regularExpression) != nil else { throw NSError(domain: "SereinServerIdentity", code: 3, userInfo: [NSLocalizedDescriptionKey: "Server identity response encoding is invalid."]) }
            let standard = value.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
            guard let bytes = Data(base64Encoded: standard + String(repeating: "=", count: (4 - standard.count % 4) % 4)), bytes.count <= maximum,
                  bytes.base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "") == value else { throw NSError(domain: "SereinServerIdentity", code: 4, userInfo: [NSLocalizedDescriptionKey: "Server identity response encoding is not canonical."]) }
            return bytes
        }
        let document = try await exchange("GET")
        guard let certificateText = document["certificate"] as? String else { throw NSError(domain: "SereinServerIdentity", code: 5, userInfo: [NSLocalizedDescriptionKey: "Server identity certificate is missing."]) }
        let certificate = try decodeCanonical(certificateText, maximum: 232)
        guard (160...232).contains(certificate.count), Array(certificate.prefix(5)) == [0x53, 0x52, 0x49, 0x44, 1] else { throw NSError(domain: "SereinServerIdentity", code: 6, userInfo: [NSLocalizedDescriptionKey: "Server identity certificate is malformed."]) }
        let idBytes = Array(certificate[5..<21])
        let serverID = UUID(uuid: (idBytes[0],idBytes[1],idBytes[2],idBytes[3],idBytes[4],idBytes[5],idBytes[6],idBytes[7],idBytes[8],idBytes[9],idBytes[10],idBytes[11],idBytes[12],idBytes[13],idBytes[14],idBytes[15])).uuidString.lowercased()
        guard (document["server_id"] as? String)?.lowercased() == serverID else { throw NSError(domain: "SereinServerIdentity", code: 7, userInfo: [NSLocalizedDescriptionKey: "Server ID does not match its identity certificate."]) }
        var currentPin = try SereinServerIdentityStore.load(origin: origin)
        if currentPin == nil {
            var bestGeneration: UInt64 = 0
            for (_, pin) in try SereinServerIdentityStore.all() where pin.count == 94 && Array(pin[5..<21]) == idBytes && Array(pin.prefix(5)) == [0x53,0x52,0x49,0x50,1] {
                let generation = pin[21..<29].reduce(UInt64(0)) { ($0 << 8) | UInt64($1) }
                if currentPin == nil || generation > bestGeneration { currentPin = pin; bestGeneration = generation }
            }
        }
        let pin = try currentPin.map { try SereinCoreBridge.updateServerIdentity(certificate: certificate, currentPin: $0) } ?? SereinCoreBridge.bootstrapServerIdentity(certificate: certificate)
        var challenge = Data(count: 32)
        guard challenge.withUnsafeMutableBytes({ SecRandomCopyBytes(kSecRandomDefault, 32, $0.baseAddress!) }) == errSecSuccess else { throw NSError(domain: "SereinServerIdentity", code: 8, userInfo: [NSLocalizedDescriptionKey: "Could not create a fresh server identity challenge."]) }
        let challengeText = challenge.base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
        let proof = try await exchange("POST", ["challenge": challengeText])
        guard proof["server_id"] as? String == document["server_id"] as? String, proof["challenge"] as? String == challengeText,
              let signatureText = proof["signature"] as? String else { throw NSError(domain: "SereinServerIdentity", code: 9, userInfo: [NSLocalizedDescriptionKey: "Server identity proof is bound to the wrong server or challenge."]) }
        let signature = try decodeCanonical(signatureText, maximum: 72)
        guard try SereinCoreBridge.verifyServerIdentityProof(certificate: certificate, challenge: challenge, signature: signature) else { throw NSError(domain: "SereinServerIdentity", code: 10, userInfo: [NSLocalizedDescriptionKey: "Server identity challenge proof is invalid."]) }
        try SereinServerIdentityStore.save(origin: origin, pin: pin)
        verifiedServerIdentityAt[origin] = Date()
    }

    func setServerOrigin(_ value: String) throws {
        let normalized = try normalizedServerOrigin(value)
        if apiBase != normalized { cancelVerification(); verifiedServerIdentityAt.removeValue(forKey: normalized) }
        apiBase = normalized
    }
    func testServerConnection(_ value: String) async -> Bool {
        let origin: String
        do { origin = try normalizedServerOrigin(value) }
        catch { connectionTestedOrigin = ""; connectionStatus = "Invalid server URL"; connectionDetails = error.localizedDescription; return false }
        connectionTestedOrigin = ""
        guard let root = URL(string: origin), let url = URL(string: "/healthz", relativeTo: root) else {
            connectionStatus = "Invalid server URL"; connectionDetails = "Enter an HTTPS server origin."; return false
        }
        var config = URLSessionConfiguration.ephemeral; config.httpCookieStorage = nil; config.httpShouldSetCookies = false; config.urlCredentialStorage = nil
        let probeSession = URLSession(configuration: config, delegate: SereinNoRedirectDelegate(), delegateQueue: nil)
        defer { probeSession.finishTasksAndInvalidate() }
        var request = URLRequest(url: url); request.httpMethod = "GET"; request.timeoutInterval = 10; request.cachePolicy = .reloadIgnoringLocalCacheData; request.setValue("application/json", forHTTPHeaderField: "Accept")
        do {
            let (data, response) = try await probeSession.data(for: request)
            guard let http = response as? HTTPURLResponse, http.statusCode == 200 || http.statusCode == 503,
                  let object = try JSONSerialization.jsonObject(with: data) as? [String: Any],
                  let healthStatus = object["status"] as? String, let service = object["service"] as? String, service == "Serein",
                  let raw = object["components"] as? [String: Any],
                  let api = raw["api"] as? String, api == "ready",
                  let database = raw["database"] as? String, ["ready", "unavailable"].contains(database),
                  let frontend = raw["frontend"] as? String, ["available", "unavailable"].contains(frontend),
                  let email = raw["email_delivery"] as? String, ["configured", "disabled"].contains(email) else {
                connectionStatus = "Could not confirm server health"; connectionDetails = "The server returned an unexpected health response."; return false
            }
            let ready = database == "ready"
            let consistent = ready ? healthStatus == "ready" && http.statusCode == 200 : healthStatus == "degraded" && http.statusCode == 503
            guard consistent else { connectionStatus = "Could not confirm server health"; connectionDetails = "The server returned inconsistent readiness information."; return false }
            try await verifyServerIdentity(origin)
            connectionTestedOrigin = origin
            connectionStatus = ready ? "Server ready · sign-in not tested" : "Reachable · degraded"
            connectionDetails = "API: \(api) · Database: \(database) · Web: \(frontend) · Email: \(email)"
            return true
        } catch {
            connectionStatus = "Not connected"; connectionDetails = "Server identity validation failed: \(error.localizedDescription)"; return false
        }
    }
    /// Creates a short-lived, origin-bound QUIC/MOQT client configuration only after
    /// the HTTPS API request and pinned Serein server-identity proof both succeed.
    /// The caller must pass the returned bytes to SereinCallNativeTransport on a worker.
    func quicCallClientConfig() async throws -> Data {
        guard let device = currentDevice, UUID(uuidString: device.id) != nil else {
            throw NSError(domain: "SereinCallTransport", code: 1, userInfo: [NSLocalizedDescriptionKey: "A signed-in device is required for QUIC calling."])
        }
        let ticketData = try await request("/api/v1/quic/session-ticket", method: "POST", values: [:])
        guard let ticket = try JSONSerialization.jsonObject(with: ticketData) as? [String: Any],
              (ticket["device_id"] as? String)?.lowercased() == device.id.lowercased(),
              let expires = ticket["expires_in_seconds"] as? Int, (1...30).contains(expires),
              let sessionTicket = ticket["ticket"] as? String,
              sessionTicket.range(of: "^[A-Za-z0-9_-]{43}$", options: .regularExpression) != nil,
              let port = ticket["quic_port"] as? Int, (1...65535).contains(port) else {
            throw NSError(domain: "SereinCallTransport", code: 2, userInfo: [NSLocalizedDescriptionKey: "The QUIC session ticket is invalid or is not bound to this device."])
        }
        // A tunnelled relay is published at a host of the server's choosing. It is a destination
        // only: `origin` remains the TLS server name and the identity pin is verified against the
        // origin's HTTPS document, so moving the transport cannot move trust. A malformed value
        // is refused, not repaired - a silently corrected host is a wrong destination.
        var quicHost: String?
        if let raw = ticket["quic_host"] {
            guard let text = raw as? String else {
                throw NSError(domain: "SereinCallTransport", code: 15, userInfo: [NSLocalizedDescriptionKey: "The QUIC relay host is malformed."])
            }
            let candidate = text.trimmingCharacters(in: .whitespacesAndNewlines)
            if !candidate.isEmpty {
                guard candidate.count <= 253,
                      candidate.range(of: "^[A-Za-z0-9._:\\-]+$", options: .regularExpression) != nil else {
                    throw NSError(domain: "SereinCallTransport", code: 15, userInfo: [NSLocalizedDescriptionKey: "The QUIC relay host is malformed."])
                }
                quicHost = candidate
            }
        }
        let origin = try normalizedServerOrigin(apiBase)
        guard let root = URL(string: origin), root.scheme?.lowercased() == "https" else {
            throw NSError(domain: "SereinCallTransport", code: 3, userInfo: [NSLocalizedDescriptionKey: "QUIC calling requires the selected HTTPS server origin."])
        }
        guard var pin = try SereinServerIdentityStore.load(origin: origin), pin.count == 94 else {
            throw NSError(domain: "SereinCallTransport", code: 4, userInfo: [NSLocalizedDescriptionKey: "The server identity has not been pinned for this origin."])
        }
        var configuration = URLSessionConfiguration.ephemeral
        configuration.httpCookieStorage = nil; configuration.httpShouldSetCookies = false; configuration.urlCredentialStorage = nil
        let identitySession = URLSession(configuration: configuration, delegate: SereinNoRedirectDelegate(), delegateQueue: nil)
        defer { identitySession.finishTasksAndInvalidate() }
        func exchange(_ method: String, _ values: [String: Any]? = nil) async throws -> [String: Any] {
            let url = URL(string: "/.well-known/serein/server-identity", relativeTo: root)!
            var request = URLRequest(url: url); request.httpMethod = method; request.timeoutInterval = 10
            request.cachePolicy = .reloadIgnoringLocalCacheData; request.setValue("application/json", forHTTPHeaderField: "Accept")
            request.setValue("no-store", forHTTPHeaderField: "Cache-Control")
            if let values { request.setValue("application/json", forHTTPHeaderField: "Content-Type"); request.httpBody = try JSONSerialization.data(withJSONObject: values) }
            let (data, response) = try await identitySession.data(for: request)
            guard data.count <= 4096, let http = response as? HTTPURLResponse, http.statusCode == 200,
                  let document = try JSONSerialization.jsonObject(with: data) as? [String: Any] else {
                throw NSError(domain: "SereinCallTransport", code: 5, userInfo: [NSLocalizedDescriptionKey: "The QUIC server identity response is invalid."])
            }
            return document
        }
        func decodeCanonical(_ value: String, maximum: Int) throws -> Data {
            guard !value.isEmpty, value.count <= maximum * 2,
                  value.range(of: "^[A-Za-z0-9_-]+$", options: .regularExpression) != nil else {
                throw NSError(domain: "SereinCallTransport", code: 6, userInfo: [NSLocalizedDescriptionKey: "Server identity encoding is malformed."])
            }
            let standard = value.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
            guard let bytes = Data(base64Encoded: standard + String(repeating: "=", count: (4 - standard.count % 4) % 4)),
                  bytes.count <= maximum,
                  bytes.base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "") == value else {
                throw NSError(domain: "SereinCallTransport", code: 7, userInfo: [NSLocalizedDescriptionKey: "Server identity encoding is not canonical."])
            }
            return bytes
        }
        let document = try await exchange("GET")
        guard let certificateText = document["certificate"] as? String else {
            throw NSError(domain: "SereinCallTransport", code: 8, userInfo: [NSLocalizedDescriptionKey: "The pinned server identity certificate is missing."])
        }
        var certificate = try decodeCanonical(certificateText, maximum: 232)
        defer { certificate.resetBytes(in: 0..<certificate.count); pin.resetBytes(in: 0..<pin.count) }
        guard (160...232).contains(certificate.count), Array(certificate.prefix(5)) == [0x53, 0x52, 0x49, 0x44, 1] else {
            throw NSError(domain: "SereinCallTransport", code: 9, userInfo: [NSLocalizedDescriptionKey: "The pinned server identity certificate is malformed."])
        }
        let idBytes = Array(certificate[5..<21])
        let serverID = UUID(uuid: (idBytes[0],idBytes[1],idBytes[2],idBytes[3],idBytes[4],idBytes[5],idBytes[6],idBytes[7],idBytes[8],idBytes[9],idBytes[10],idBytes[11],idBytes[12],idBytes[13],idBytes[14],idBytes[15])).uuidString.lowercased()
        guard (document["server_id"] as? String)?.lowercased() == serverID else {
            throw NSError(domain: "SereinCallTransport", code: 10, userInfo: [NSLocalizedDescriptionKey: "Server ID does not match its pinned identity certificate."])
        }
        pin = try SereinCoreBridge.updateServerIdentity(certificate: certificate, currentPin: pin)
        var challenge = Data(count: 32)
        guard challenge.withUnsafeMutableBytes({ SecRandomCopyBytes(kSecRandomDefault, 32, $0.baseAddress!) }) == errSecSuccess else {
            throw NSError(domain: "SereinCallTransport", code: 11, userInfo: [NSLocalizedDescriptionKey: "Could not create a fresh server identity challenge."])
        }
        defer { challenge.resetBytes(in: 0..<challenge.count) }
        let challengeText = challenge.base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "")
        let proof = try await exchange("POST", ["challenge": challengeText])
        guard proof["server_id"] as? String == document["server_id"] as? String,
              proof["challenge"] as? String == challengeText,
              let signatureText = proof["signature"] as? String else {
            throw NSError(domain: "SereinCallTransport", code: 12, userInfo: [NSLocalizedDescriptionKey: "Fresh server identity proof is bound to the wrong challenge or server."])
        }
        var signature = try decodeCanonical(signatureText, maximum: 72)
        defer { signature.resetBytes(in: 0..<signature.count) }
        guard try SereinCoreBridge.verifyServerIdentityProof(certificate: certificate, challenge: challenge, signature: signature) else {
            throw NSError(domain: "SereinCallTransport", code: 13, userInfo: [NSLocalizedDescriptionKey: "Fresh server identity proof is invalid."])
        }
        try SereinServerIdentityStore.save(origin: origin, pin: pin)
        var destinationCID = Data(count: 12), localCID = Data(count: 12)
        guard destinationCID.withUnsafeMutableBytes({ SecRandomCopyBytes(kSecRandomDefault, 12, $0.baseAddress!) }) == errSecSuccess,
              localCID.withUnsafeMutableBytes({ SecRandomCopyBytes(kSecRandomDefault, 12, $0.baseAddress!) }) == errSecSuccess else {
            throw NSError(domain: "SereinCallTransport", code: 14, userInfo: [NSLocalizedDescriptionKey: "Could not create fresh QUIC connection IDs."])
        }
        defer { destinationCID.resetBytes(in: 0..<destinationCID.count); localCID.resetBytes(in: 0..<localCID.count) }
        func base64URL(_ bytes: Data) -> String { bytes.base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "") }
        var values: [String: Any] = [
            "version": 1, "origin": origin, "quic_port": port, "device_id": device.id.lowercased(),
            "session_token": sessionTicket, "identity_certificate_b64": certificateText,
            "identity_pin_b64": base64URL(pin), "identity_proof_challenge_b64": challengeText,
            "identity_proof_signature_b64": signatureText,
            "initial_destination_cid_b64": base64URL(destinationCID), "local_cid_b64": base64URL(localCID), "timeout_ms": 10000
        ]
        if let quicHost = quicHost { values["quic_host"] = quicHost }
        return try JSONSerialization.data(withJSONObject: values, options: [.sortedKeys])
    }

    func signIn(identity: String, password: String) async {
        let normalizedIdentity = identity.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        pendingLoginIdentity = normalizedIdentity
        pendingLoginPassword = password
        verificationPurpose = "login"
        await authenticate(path: "/api/v1/auth/login", values: ["identity": normalizedIdentity, "password": password])
    }
    func register(username: String, email: String, displayName: String, password: String) async {
        busy = true; errorMessage = nil; statusMessage = nil
        defer { busy = false }
        let cleanEmail = email.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        do {
            _ = try await request("/api/v1/auth/register", method: "POST", values: [
                "username": username.trimmingCharacters(in: .whitespacesAndNewlines).lowercased(),
                "email": cleanEmail,
                "display_name": displayName.trimmingCharacters(in: .whitespacesAndNewlines),
                "password": password
            ])
            verificationRequired = true; verificationIdentity = cleanEmail; verificationEmail = cleanEmail; verificationPurpose = "email"
            pendingLoginIdentity = ""; pendingLoginPassword = ""
            statusMessage = "Check your email for a six-digit verification code."
        } catch {
            let ns = error as NSError
            if ns.userInfo["verificationRequired"] as? Bool == true,
               let address = ns.userInfo["verificationEmail"] as? String {
                verificationRequired = true; verificationEmail = address; verificationIdentity = address; verificationPurpose = "email"
                pendingLoginIdentity = ""; pendingLoginPassword = ""
            }
            errorMessage = error.localizedDescription
        }
    }
    func verifyEmail(code: String, email: String) async {
        busy = true; errorMessage = nil; statusMessage = nil
        defer { busy = false }
        do {
            let loginOtp = verificationPurpose == "login"
            let path = loginOtp ? "/api/v1/auth/verify-login" : "/api/v1/auth/verify-email"
            let values: [String: Any] = loginOtp
                ? ["identity": pendingLoginIdentity, "password": pendingLoginPassword, "code": code, "device_name": "Serein iOS", "device_platform": "ios", "device_id": deviceID]
                : ["email": email.trimmingCharacters(in: .whitespacesAndNewlines).lowercased(), "code": code, "device_name": "Serein iOS", "device_platform": "ios", "device_id": deviceID]
            let data = try await request(path, method: "POST", values: values)
            let reply = try JSONDecoder().decode(SereinAuthReply.self, from: data)
            user = reply.account.user; currentDevice = reply.account.device
            defaults.set(reply.account.device.id, forKey: "serein.device-id")
            cancelVerification()
            await ensureDeviceKeyEnrollment()
            await refreshAccountData()
        } catch { errorMessage = error.localizedDescription }
    }
    func cancelVerification() {
        verificationRequired = false; verificationIdentity = ""; verificationEmail = ""; verificationPurpose = "email"
        pendingLoginIdentity = ""; pendingLoginPassword = ""
    }
    func resendVerification(identity: String) async -> Int? {
        busy = true; errorMessage = nil; statusMessage = nil
        defer { busy = false }
        do {
            let data = try await request("/api/v1/auth/resend-verification", method: "POST", values: ["identity": identity.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()])
            let reply = try JSONDecoder().decode(SereinMessageReply.self, from: data)
            statusMessage = reply.message; return reply.retry_after_seconds ?? 60
        } catch {
            let ns = error as NSError; errorMessage = error.localizedDescription
            return ns.userInfo["retryAfterSeconds"] as? Int
        }
    }
    private var deviceID: String { defaults.string(forKey: "serein.device-id") ?? UUID().uuidString.lowercased() }
    var backupDeviceID: String { deviceID }

    private func ensureDeviceKeyEnrollment() async {
        guard let user, let device = currentDevice else { return }
        do {
            let layer1 = try SereinDeviceCrypto.loadOrCreate(userID: user.id, deviceID: device.id)
            let layer2 = try SereinDeviceCrypto.loadOrCreateLayer2(userID: user.id, deviceID: device.id)
            let signing = try SereinDeviceCrypto.loadOrCreateSigning(userID:user.id,deviceID:device.id)
            let publicKey = layer1.publicJWK(), layer2PublicKey = layer2.publicJWK(), signingPublicKey = SereinDeviceCrypto.signingPublicJWK(signing)
            let fingerprint = try SereinDeviceCrypto.fingerprintBundle(layer1: publicKey, layer2: layer2PublicKey)
            let capability = SereinCoreBridge.version == "unavailable" ? 2 : 3
            let rotationTimestamp=Int(Date().timeIntervalSince1970)
            let initialProof=try SereinDeviceCrypto.signDeviceKeyRotation(signing,userID:user.id,deviceID:device.id,oldFingerprint:"",newFingerprint:fingerprint,timestamp:rotationTimestamp,epoch:1)
            let response = try await registerDeviceKey(publicKey, layer2PublicJWK: layer2PublicKey, signingPublicJWK:signingPublicKey, rotationProof:initialProof, rotationTimestamp:rotationTimestamp, keyEpoch:1, ratchetVersion: capability)
            guard response["fingerprint"] as? String == fingerprint else { throw SereinDeviceCrypto.CryptoError.invalidPublicKey }
            statusMessage = nil
        } catch {
            statusMessage = "This device's encryption keys are not registered yet: \(error.localizedDescription)"
        }
    }

    private func authenticate(path: String, values: [String: Any]) async {
        busy = true; errorMessage = nil; statusMessage = nil
        defer { busy = false }
        do {
            let data = try await request(path, method: "POST", values: values)
            let reply = try JSONDecoder().decode(SereinAuthReply.self, from: data)
            user = reply.account.user; currentDevice = reply.account.device
            defaults.set(reply.account.device.id, forKey: "serein.device-id")
            if path == "/api/v1/auth/login" { pendingLoginIdentity = ""; pendingLoginPassword = "" }
            await ensureDeviceKeyEnrollment()
            await refreshAccountData()
        } catch {
            let ns = error as NSError
            if path == "/api/v1/auth/login", ns.userInfo["verificationRequired"] as? Bool == true {
                let address = (ns.userInfo["verificationEmail"] as? String ?? "").lowercased()
                verificationRequired = true; verificationEmail = address
                verificationPurpose = (ns.userInfo["verificationPurpose"] as? String) == "login" ? "login" : "email"
                verificationIdentity = verificationPurpose == "login" ? pendingLoginIdentity : address
                errorMessage = error.localizedDescription
            } else { errorMessage = error.localizedDescription }
        }
    }
    func restoreSession() async {
        guard !sessionRestoreInProgress,
              let root = URL(string: apiBase),
              HTTPCookieStorage.shared.cookies(for: root)?.contains(where: { $0.name == "serein_session" }) == true else {
            if URL(string: apiBase).flatMap({ origin in HTTPCookieStorage.shared.cookies(for: origin)?.contains(where: { $0.name == "serein_session" }) }) != true { sessionRestoreAvailable = false; startupReady = true }
            return
        }
        sessionRestoreInProgress = true; sessionRestoreAvailable = true; startupReady = false
        defer { sessionRestoreInProgress = false; startupReady = true }
        for attempt in 0..<3 {
            do {
                let data = try await request("/api/v1/me")
                let reply = try JSONDecoder().decode(SereinAccountReply.self, from: data)
                user = reply.user; currentDevice = reply.device
                defaults.set(reply.device.id, forKey: "serein.device-id")
                sessionRestoreAvailable = false; statusMessage = nil
                await ensureDeviceKeyEnrollment()
                await refreshAccountData()
                return
            } catch {
                let ns = error as NSError
                if ns.domain == "SereinAPI" && ns.code == 401 {
                    sessionRestoreAvailable = false; statusMessage = "This saved session has expired. Sign in again to continue."; return
                }
                if attempt < 2 {
                    statusMessage = "The server could not be reached. Retrying your saved session…"
                    try? await Task.sleep(nanoseconds: UInt64(250_000_000 * (1 << attempt)))
                    continue
                }
                sessionRestoreAvailable = HTTPCookieStorage.shared.cookies(for: root)?.contains(where: { $0.name == "serein_session" }) == true
                statusMessage = sessionRestoreAvailable ? "Connection is unavailable. Your saved session is still stored; retry when the server is reachable." : "Sign in again to continue."
                return
            }
        }
    }
    private func refreshResponse(_ path: String) async -> SereinRefreshResponse {
        do { return SereinRefreshResponse(data: try await request(path), error: nil) }
        catch { return SereinRefreshResponse(data: nil, error: error.localizedDescription) }
    }
    func refreshAccountData() async {
        async let contactsResponse = refreshResponse("/api/v1/contacts")
        async let requestsResponse = refreshResponse("/api/v1/contact-requests")
        async let blocksResponse = refreshResponse("/api/v1/blocks")
        async let devicesResponse = refreshResponse("/api/v1/devices")
        async let settingsResponse = refreshResponse("/api/v1/settings")
        let (c, r, b, d, s) = await (contactsResponse, requestsResponse, blocksResponse, devicesResponse, settingsResponse)
        var failures: [String] = []
        if let data = c.data {
            do { contacts = try JSONDecoder().decode([SereinContact].self, from: data) }
            catch { failures.append("contacts: \(error.localizedDescription)") }
        } else { failures.append("contacts: \(c.error ?? "request failed")") }
        if let data = r.data {
            do { contactRequests = try JSONDecoder().decode([SereinContactRequest].self, from: data) }
            catch { failures.append("contact requests: \(error.localizedDescription)") }
        } else { failures.append("contact requests: \(r.error ?? "request failed")") }
        if let data = b.data {
            do { blocks = try JSONDecoder().decode([SereinBlock].self, from: data) }
            catch { failures.append("blocked accounts: \(error.localizedDescription)") }
        } else { failures.append("blocked accounts: \(b.error ?? "request failed")") }
        if let data = d.data {
            do { devices = try JSONDecoder().decode([SereinDevice].self, from: data); deviceSessionsError = nil }
            catch { deviceSessionsError = "Signed-in device sessions are unavailable: \(error.localizedDescription)" }
        } else { deviceSessionsError = "Signed-in device sessions are unavailable: \(d.error ?? "request failed")" }
        if let data = s.data {
            do {
                let prefs = try JSONSerialization.jsonObject(with: data) as? [String: Any] ?? [:]
                theme = ["system", "light", "dark"].contains(prefs["theme"] as? String ?? "") ? (prefs["theme"] as? String ?? "system") : "system"
                let savedScale = prefs["font_scale"] as? String ?? "system"
                fontScale = ["system", "standard", "large", "extra_large"].contains(savedScale) ? (savedScale == "standard" ? "system" : savedScale) : "system"
                reduceMotion = prefs["reduce_motion"] as? Bool ?? false
                notifications = prefs["notifications"] as? Bool ?? false
                defaults.set(notifications, forKey: "serein.notifications.enabled")
                presenceVisibility = (prefs["presence_visibility"] as? String) == "nobody" ? "nobody" : "contacts"
                allowContactRequests = prefs["allow_contact_requests"] as? Bool ?? true
                discoverableByEmail = prefs["discoverable_by_email"] as? Bool ?? false
            } catch { failures.append("settings: \(error.localizedDescription)") }
        } else { failures.append("settings: \(s.error ?? "request failed")") }
        errorMessage = failures.isEmpty ? nil : "Some account details could not be refreshed: \(failures.joined(separator: "; "))"
    }
    func refreshDeviceSessions() async {
        let response = await refreshResponse("/api/v1/devices")
        guard let data = response.data else {
            deviceSessionsError = "Signed-in device sessions are unavailable: \(response.error ?? "request failed")"
            return
        }
        do { devices = try JSONDecoder().decode([SereinDevice].self, from: data); deviceSessionsError = nil }
        catch { deviceSessionsError = "Signed-in device sessions are unavailable: \(error.localizedDescription)" }
    }
    func contactsData() async throws -> Data { try await request("/api/v1/contacts") }
    func lookupContact(identity: String) async throws -> SereinContactLookup? {
        var components = URLComponents(); components.path = "/api/v1/contact-lookup"; components.queryItems = [URLQueryItem(name: "identity", value: identity)]
        let data = try await request(components.string ?? "/api/v1/contact-lookup")
        return try JSONDecoder().decode(SereinContactLookupEnvelope.self, from: data).result
    }
    private var presenceRefreshInFlight = false
    func refreshContactPresence() async {
        guard !presenceRefreshInFlight else { return }
        presenceRefreshInFlight = true
        defer { presenceRefreshInFlight = false }
        do {
            let data = try await request("/api/v1/contacts")
            contacts = try JSONDecoder().decode([SereinContact].self, from: data)
        } catch { /* Keep the last known presence snapshot if a transient refresh fails. */ }
    }
    func requestBackupKey(accountID: String, username: String) async throws -> Data {
        guard let accountUUID = UUID(uuidString: accountID), let deviceUUID = UUID(uuidString: deviceID) else {
            throw NSError(domain: "SereinBackupKey", code: 1, userInfo: [NSLocalizedDescriptionKey: "Signed-in account or device identity is unavailable."])
        }
        let account = accountUUID.uuidString.lowercased(), device = deviceUUID.uuidString.lowercased(), boundUsername = username.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard boundUsername.range(of: #"^[a-z0-9_.-]{3,32}$"#, options: .regularExpression) != nil else { throw NSError(domain: "SereinBackupKey", code: 5, userInfo: [NSLocalizedDescriptionKey: "Signed-in username is invalid."]) }
        let ephemeral = P256.KeyAgreement.PrivateKey()
        let point = ephemeral.publicKey.x963Representation
        guard point.count == 65, point.first == 4 else { throw NSError(domain: "SereinBackupKey", code: 2, userInfo: [NSLocalizedDescriptionKey: "Could not prepare a one-use backup key request."]) }
        let clientX = base64URL(Data(point[1..<33])), clientY = base64URL(Data(point[33..<65]))
        let clientJWK: [String: String] = ["kty": "EC", "crv": "P-256", "x": clientX, "y": clientY]
        let response = try await request("/api/v1/backups/key-envelope", method: "POST", values: ["client_public_key": clientJWK, "envelope_version": 2])
        guard let envelope = try JSONSerialization.jsonObject(with: response) as? [String: Any],
              envelope["key_version"] as? Int == 1,
              let server = envelope["server_public_key"] as? [String: String],
              server["kty"] == "EC", server["crv"] == "P-256",
              let sxText = server["x"], let syText = server["y"],
              let sx = decodeBackupBase64URL(sxText), sx.count == 32,
              let sy = decodeBackupBase64URL(syText), sy.count == 32,
              let saltText = envelope["salt"] as? String, let salt = decodeBackupBase64URL(saltText), salt.count == 32,
              let nonceText = envelope["nonce"] as? String, let nonce = decodeBackupBase64URL(nonceText), nonce.count == 12,
              let ciphertextText = envelope["ciphertext"] as? String, let ciphertext = decodeBackupBase64URL(ciphertextText), ciphertext.count == 48 else {
            throw NSError(domain: "SereinBackupKey", code: 3, userInfo: [NSLocalizedDescriptionKey: "The server backup key envelope is malformed."])
        }
        var serverPoint = Data([4]); serverPoint.append(sx); serverPoint.append(sy)
        let serverPublic = try P256.KeyAgreement.PublicKey(x963Representation: serverPoint)
        let shared = try ephemeral.sharedSecretFromKeyAgreement(with: serverPublic)
        let info = try JSONSerialization.data(withJSONObject: ["serein-backup-key-envelope-kdf-v2", account, boundUsername, device, 2, clientX, clientY, sxText, syText] as [Any], options: [.fragmentsAllowed])
        let aad = try JSONSerialization.data(withJSONObject: ["serein-backup-key-envelope-aad-v2", account, boundUsername, device, 2, clientX, clientY, sxText, syText, saltText, nonceText] as [Any], options: [.fragmentsAllowed])
        let wrappingKey = shared.hkdfDerivedSymmetricKey(using: SHA256.self, salt: salt, sharedInfo: info, outputByteCount: 32)
        let box = try AES.GCM.SealedBox(nonce: AES.GCM.Nonce(data: nonce), ciphertext: Data(ciphertext.prefix(32)), tag: Data(ciphertext.suffix(16)))
        let clear = try AES.GCM.open(box, using: wrappingKey, authenticating: aad)
        guard clear.count == 32 else { throw NSError(domain: "SereinBackupKey", code: 4, userInfo: [NSLocalizedDescriptionKey: "The server backup key envelope contained an invalid key."]) }
        return clear
    }
    private func base64URL(_ data: Data) -> String { data.base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "") }
    private func decodeBackupBase64URL(_ value: String) -> Data? {
        guard !value.isEmpty, value.range(of: #"^[A-Za-z0-9_-]+$"#, options: .regularExpression) != nil else { return nil }
        let standard = value.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        return Data(base64Encoded: standard + String(repeating: "=", count: (4 - standard.count % 4) % 4))
    }
    func registerDeviceKey(_ publicJWK: [String: String], layer2PublicJWK: [String: String], signingPublicJWK:[String:String], rotationProof:String, rotationTimestamp:Int, keyEpoch:Int, ratchetVersion: Int) async throws -> [String: Any] {
        guard ratchetVersion == 2 || ratchetVersion == 3 else { throw APIError.invalidResponse }
        let data = try await request("/api/v1/device-key", method: "PUT", values: ["algorithm": "ECDH-P256", "public_key": publicJWK, "layer2_public_key": layer2PublicJWK, "ratchet_version": ratchetVersion, "signing_public_key":signingPublicJWK, "key_epoch":keyEpoch, "rotation_proof":rotationProof, "rotation_timestamp":rotationTimestamp])
        return try JSONSerialization.jsonObject(with: data) as? [String: Any] ?? [:]
    }
    func contactDeviceKeys(_ contactID: String) async throws -> [String: Any] {
        let data = try await request("/api/v1/contacts/\(contactID)/device-keys")
        return try JSONSerialization.jsonObject(with: data) as? [String: Any] ?? [:]
    }
    /// Volatile active-call-scoped public signing-key lookup for cross-contact group peers.
    func callMemberKeys(callID: String, userID: String) async throws -> [String: Any] {
        let data = try await request("/api/v1/call-member-keys/\(callID)/\(userID)")
        return try JSONSerialization.jsonObject(with: data) as? [String: Any] ?? [:]
    }
    func ownDeviceKeyDirectory() async throws -> [String:Any] { let data=try await request("/api/v1/device-keys");return try JSONSerialization.jsonObject(with:data) as? [String:Any] ?? [:] }
    func createHistorySyncRequest() async throws -> [String:Any] { let data=try await request("/api/v1/history-sync/requests",method:"POST",values:[:]);return try JSONSerialization.jsonObject(with:data) as? [String:Any] ?? [:] }
    func historySyncRequests() async throws -> [[String:Any]] { let data=try await request("/api/v1/history-sync/requests");return try JSONSerialization.jsonObject(with:data) as? [[String:Any]] ?? [] }
    func putHistorySyncBatch(_ requestID:String,values:[String:Any]) async throws -> [String:Any] {let data=try await request("/api/v1/history-sync/requests/\(requestID)/batches",method:"POST",values:values);return try JSONSerialization.jsonObject(with:data) as? [String:Any] ?? [:]}
    func historySyncBatches(_ requestID:String) async throws -> [String:Any] {let data=try await request("/api/v1/history-sync/requests/\(requestID)/batches");return try JSONSerialization.jsonObject(with:data) as? [String:Any] ?? [:]}
    func acknowledgeHistorySync(_ requestID:String) async throws {_ = try await request("/api/v1/history-sync/requests/\(requestID)/ack",method:"POST",values:[:])}
    func cancelHistorySync(_ requestID:String) async throws {_ = try await request("/api/v1/history-sync/requests/\(requestID)",method:"DELETE")}
    func promoteCurrentDeviceToMain() async throws {_ = try await request("/api/v1/devices/main",method:"POST",values:[:])}
    func messageHistory(afterCreatedAt: String? = nil, afterID: String? = nil) async throws -> Data {
        var components = URLComponents(); components.path = "/api/v1/messages"
        var items = [URLQueryItem(name: "limit", value: "100")]
        if let afterCreatedAt, let afterID { items.append(URLQueryItem(name: "after_created_at", value: afterCreatedAt)); items.append(URLQueryItem(name: "after_id", value: afterID)) }
        components.queryItems = items
        return try await request(components.string ?? "/api/v1/messages?limit=100")
    }
    func acknowledgeMessage(_ id: String) async throws { _ = try await request("/api/v1/messages/\(id)/ack", method: "POST", values: [:]) }
    func markMessageRead(_ id: String) async throws { _ = try await request("/api/v1/messages/\(id)/read", method: "POST", values: [:]) }
    func markMessagesRead(_ ids: [String]) async throws { guard !ids.isEmpty else { return }; _ = try await request("/api/v1/messages/read", method: "POST", values: ["ids": ids]) }
    func messageReceipts(ids: [String]) async throws -> Data { try await request("/api/v1/messages/receipts", method: "POST", values: ["ids": ids]) }
    func messageDeletions(afterCreatedAt:String?,afterID:String?) async throws -> Data {
        var components=URLComponents();components.path="/api/v1/messages/deletions";var items=[URLQueryItem(name:"limit",value:"100")]
        if let afterCreatedAt,let afterID { items.append(URLQueryItem(name:"after_created_at",value:afterCreatedAt));items.append(URLQueryItem(name:"after_id",value:afterID)) }
        components.queryItems=items;guard let path=components.string else{throw URLError(.badURL)};return try await request(path)
    }
    func deleteMessages(scope:String,messages:[[String:Any]]) async throws { _ = try await request("/api/v1/messages/deletions",method:"POST",values:["scope":scope,"messages":messages]) }
    func expiredMessages(contactID: String, afterCreatedAt: String?, afterID: String?) async throws -> Data {
        var components=URLComponents();components.path="/api/v1/messages/expiries";var items=[URLQueryItem(name:"contact_id",value:contactID),URLQueryItem(name:"limit",value:"100")]
        if let afterCreatedAt,let afterID { items.append(URLQueryItem(name:"after_created_at",value:afterCreatedAt));items.append(URLQueryItem(name:"after_id",value:afterID)) }
        components.queryItems=items;guard let path=components.string else { throw URLError(.badURL) };return try await request(path)
    }
    func sendEncryptedEnvelope(id: String, to deviceID: String, iv: String, ciphertext: String, cryptoVersion: Int) async throws {
        _ = try await request("/api/v1/messages", method: "POST", values: ["id": id, "to": deviceID, "crypto_version": cryptoVersion, "iv": iv, "ciphertext": ciphertext])
    }
    func transfersData() async throws -> Data { try await request("/api/v1/transfers") }
    func createTransfer(_ values: [String: Any]) async throws { _ = try await request("/api/v1/transfers", method: "POST", values: values) }
    func acknowledgeTransfer(_ id: String) async throws { _ = try await request("/api/v1/transfers/\(id)/ack", method: "POST", values: [:]) }
    func abortTransfer(_ id: String) async throws { _ = try await request("/api/v1/transfers/\(id)", method: "DELETE") }
    func uploadTransferChunk(_ id: String, index: Int, ciphertext: Data, digest: String) async throws {
        _ = try await transferRequest("/api/v1/transfers/\(id)/chunks/\(index)", method: "PUT", body: ciphertext, headers: ["Content-Type": "application/octet-stream", "X-Chunk-SHA256": digest])
    }
    func downloadTransferChunk(_ id: String, index: Int) async throws -> (Data, String) {
        let (data, response) = try await transferRequest("/api/v1/transfers/\(id)/chunks/\(index)", method: "GET", body: nil, headers: ["Accept": "application/octet-stream"])
        guard let digest = response.value(forHTTPHeaderField: "X-Chunk-SHA256"), digest.count == 64 else { throw URLError(.cannotDecodeContentData) }
        return (data, digest.lowercased())
    }
    private func transferRequest(_ path: String, method: String, body: Data?, headers: [String: String]) async throws -> (Data, HTTPURLResponse) {
        let base = apiBase.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        guard let root = URL(string: base), root.scheme?.lowercased() == "https", root.host != nil, root.user == nil, root.password == nil, root.query == nil, root.fragment == nil,
              let url = URL(string: path, relativeTo: root) else { throw URLError(.badURL) }
        var request = URLRequest(url: url); request.httpMethod = method; request.timeoutInterval = 40
        request.cachePolicy = .reloadIgnoringLocalCacheData
        for (key, value) in headers { request.setValue(value, forHTTPHeaderField: key) }
        request.httpBody = body
        let (stream, response) = try await session.bytes(for: request)
        guard let http = response as? HTTPURLResponse else { throw URLError(.badServerResponse) }
        let maximum = 512 * 1024
        if let length = http.value(forHTTPHeaderField: "Content-Length"), let declared = Int(length), declared > maximum {
            throw NSError(domain: "SereinTransfer", code: 1, userInfo: [NSLocalizedDescriptionKey: "Transfer chunk exceeded its response size limit."])
        }
        var data = Data()
        if let length = http.value(forHTTPHeaderField: "Content-Length"), let declared = Int(length), declared > 0 { data.reserveCapacity(min(declared, maximum)) }
        for try await byte in stream {
            guard data.count < maximum else { throw NSError(domain: "SereinTransfer", code: 1, userInfo: [NSLocalizedDescriptionKey: "Transfer chunk exceeded its response size limit."]) }
            data.append(byte)
        }
        guard (200..<300).contains(http.statusCode) else {
            let reply = try? JSONDecoder().decode(SereinErrorReply.self, from: data)
            throw NSError(domain: "SereinTransfer", code: http.statusCode, userInfo: [NSLocalizedDescriptionKey: reply?.error ?? "Transfer request failed (\(http.statusCode))."])
        }
        return (data, http)
    }
    @discardableResult func addContact(identity: String, expectedUsername: String? = nil) async -> Bool {
        do {
            _ = try await request("/api/v1/contact-requests", method: "POST", values: ["identity": identity])
            await refreshAccountData()
            if let expectedUsername, contactRequests.contains(where: { $0.direction == "sent" && $0.username == expectedUsername }) {
                errorMessage = "Request sent to @\(expectedUsername). You can track it in Requests until accepted."; return true
            }
            errorMessage = "No pending request could be confirmed. The account’s privacy setting or request limit may have changed; check Requests and try again later."
            return false
        } catch { errorMessage = error.localizedDescription; return false }
    }
    func acceptContactRequest(_ request: SereinContactRequest) async {
        do { _ = try await self.request("/api/v1/contact-requests/\(request.id)/accept", method: "POST", values: [:]); await refreshAccountData() }
        catch { errorMessage = error.localizedDescription }
    }
    func dismissContactRequest(_ request: SereinContactRequest) async {
        do { _ = try await self.request("/api/v1/contact-requests/\(request.id)", method: "DELETE"); await refreshAccountData() }
        catch { errorMessage = error.localizedDescription }
    }
    func block(_ contact: SereinContact) async {
        if let user { do { let local=SereinLocalStore(accountID:user.id); try local.setMetadata(["user_id":contact.user_id,"username":contact.username,"display_name":contact.display_name,"blocked":true,"history_only":true],for:"blocked-chat:\(contact.user_id)") } catch { errorMessage="The local saved-chat label could not be stored: \(error.localizedDescription)";return } }
        do { _ = try await request("/api/v1/blocks/\(contact.user_id)", method: "PUT", values: [:]); await refreshAccountData() }
        catch { errorMessage = error.localizedDescription }
    }
    func unblock(_ blocked: SereinBlock) async {
        do {
            _ = try await request("/api/v1/blocks/\(blocked.user_id)", method: "DELETE")
            if let user,let local=try? SereinLocalStore(accountID:user.id),var saved=local.metadata("blocked-chat:\(blocked.user_id)"),let _ = saved["user_id"] { saved["blocked"]=false;saved["history_only"]=true;try? local.setMetadata(saved,for:"blocked-chat:\(blocked.user_id)") }
            await refreshAccountData()
        } catch { errorMessage = error.localizedDescription }
    }
    func removeContact(_ contact: SereinContact) async {
        do { _ = try await request("/api/v1/contacts/\(contact.user_id)", method: "DELETE"); await refreshAccountData() }
        catch { errorMessage = error.localizedDescription }
    }
    func deleteAccount(password: String) async -> (deleted: Bool, localDataCleared: Bool, error: String?) {
        guard let user else { return (false, false, "Sign in again before deleting the account.") }
        do {
            _ = try await request("/api/v1/me", method: "DELETE", values: ["password": password])
            var cleared = true
            do { try SereinLocalStore.delete(accountID: user.id) } catch { cleared = false }
            do { try SereinDeviceCrypto.deleteAccountKeys(userID: user.id) } catch { cleared = false }
            if !SereinAttachmentStore.shared.deleteForAccount(user.id) { cleared = false }
            if let root = URL(string: apiBase), let cookies = HTTPCookieStorage.shared.cookies(for: root) { cookies.filter { $0.name == "serein_session" }.forEach { HTTPCookieStorage.shared.deleteCookie($0) } }
            defaults.removeObject(forKey: "serein.device-id")
            self.user = nil; currentDevice = nil; contacts = []; contactRequests = []; blocks = []; devices = []; deviceSessionsError = nil
            cancelVerification()
            return (true, cleared, nil)
        } catch { return (false, false, error.localizedDescription) }
    }
    func setNotificationsEnabled(_ enabled: Bool) async -> Bool {
        let center = UNUserNotificationCenter.current()
        var allowed = false
        if enabled {
            let current = await center.notificationSettings()
            switch current.authorizationStatus {
            case .notDetermined:
                do { allowed = try await center.requestAuthorization(options: [.alert, .sound, .badge]) }
                catch { errorMessage = error.localizedDescription }
            case .authorized, .provisional, .ephemeral: allowed = true
            case .denied: allowed = false
            @unknown default: allowed = false
            }
        }
        notifications = enabled && allowed
        defaults.set(notifications, forKey: "serein.notifications.enabled")
        await savePreferences()
        return notifications == enabled
    }
    func notificationAuthorizationStatus() async -> UNAuthorizationStatus {
        let settings = await UNUserNotificationCenter.current().notificationSettings()
        return settings.authorizationStatus
    }
    func notifyIncomingMessage() {
        guard notifications, defaults.bool(forKey: "serein.notifications.enabled") else { return }
        let center = UNUserNotificationCenter.current()
        let content = UNMutableNotificationContent()
        content.title = "New encrypted message"
        content.body = "You have a new encrypted message in Serein."
        content.sound = defaults.object(forKey: "serein.notifications.sound") as? Bool == false ? nil : .default
        let request = UNNotificationRequest(identifier: UUID().uuidString, content: content, trigger: UNTimeIntervalNotificationTrigger(timeInterval: 1, repeats: false))
        center.add(request) { _ in }
    }
    func savePreferences() async {
        defaults.set(notifications, forKey: "serein.notifications.enabled")
        do {
            _ = try await request("/api/v1/settings", method: "PUT", values: ["theme": theme, "font_scale": fontScale, "reduce_motion": reduceMotion, "notifications": notifications, "presence_visibility": presenceVisibility, "allow_contact_requests": allowContactRequests, "discoverable_by_email": discoverableByEmail])
        } catch { errorMessage = error.localizedDescription }
    }
    func revoke(_ device: SereinDevice) async {
        do { _ = try await request("/api/v1/devices/\(device.id)", method: "DELETE"); await refreshAccountData() }
        catch { errorMessage = error.localizedDescription }
    }
    func revokeOthers() async {
        do { _ = try await request("/api/v1/devices/revoke-others", method: "POST", values: [:]); await refreshAccountData() }
        catch { errorMessage = error.localizedDescription }
    }
    func signOut() async -> Bool {
        do { _ = try await request("/api/v1/auth/logout", method: "POST", values: [:]) }
        catch { errorMessage = error.localizedDescription; return false }
        if let root = URL(string: apiBase), let cookies = HTTPCookieStorage.shared.cookies(for: root) {
            cookies.filter { $0.name == "serein_session" }.forEach { HTTPCookieStorage.shared.deleteCookie($0) }
        }
user = nil; currentDevice = nil; contacts = []; contactRequests = []; blocks = []; devices = []; deviceSessionsError = nil
        cancelVerification()
        return true
    }
    private func request(_ path: String, method: String = "GET", values: [String: Any]? = nil) async throws -> Data {
        let base = apiBase.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
        guard let root = URL(string: base), root.scheme?.lowercased() == "https", root.host != nil, root.user == nil, root.password == nil, root.query == nil, root.fragment == nil, let url = URL(string: path, relativeTo: root) else {
            throw NSError(domain: "SereinAPI", code: 1, userInfo: [NSLocalizedDescriptionKey: "Enter a valid HTTPS API URL."])
        }
        try await verifyServerIdentity(normalizedServerOrigin(apiBase))
        var request = URLRequest(url: url); request.httpMethod = method
        request.timeoutInterval = 20; request.setValue("application/json", forHTTPHeaderField: "Accept")
        if method == "POST", path == "/api/v1/quic/session-ticket" {
            request.setValue("ios-v1", forHTTPHeaderField: "X-Serein-Native-Client")
            request.cachePolicy = .reloadIgnoringLocalCacheData
        }
        if let values { request.setValue("application/json", forHTTPHeaderField: "Content-Type"); request.httpBody = try JSONSerialization.data(withJSONObject: values) }
        let (data, response) = try await session.data(for: request)
        guard let http = response as? HTTPURLResponse else { throw URLError(.badServerResponse) }
        guard (200..<300).contains(http.statusCode) else {
            if http.statusCode == 401, let cookies = HTTPCookieStorage.shared.cookies(for: root) { cookies.filter { $0.name == "serein_session" }.forEach { HTTPCookieStorage.shared.deleteCookie($0) } }
            let reply = try? JSONDecoder().decode(SereinErrorReply.self, from: data)
            let detail = reply?.error ?? "API request failed (\(http.statusCode))."
            var info: [String: Any] = [NSLocalizedDescriptionKey: detail]
            if reply?.verification?.required == true {
                info["verificationRequired"] = true
                info["verificationEmail"] = reply?.verification?.email ?? ""
                info["verificationPurpose"] = reply?.verification?.purpose ?? "email"
            }
            if let retry = reply?.retry_after_seconds { info["retryAfterSeconds"] = retry }
            throw NSError(domain: "SereinAPI", code: http.statusCode, userInfo: info)
        }
        return data
    }

    // MARK: - Call wake-ups

    /// Tell the server which VoIP token rings this phone.
    ///
    /// The body is the same one every client posts to `/api/v1/devices/push`: a platform name and
    /// the address it can be reached at. iOS sends a token, Android and a browser send a Web Push
    /// subscription — the server validates both shapes and the phone is rung the same way.
    @discardableResult
    func registerVoipPushToken(_ token: String) async throws -> Bool {
        guard token.range(of: #"^[0-9a-f]{64}$"#, options: .regularExpression) != nil else {
            throw NSError(domain: "SereinAPI", code: 2, userInfo: [NSLocalizedDescriptionKey: "A VoIP token is 32 bytes of hexadecimal."])
        }
        _ = try await request("/api/v1/devices/push", method: "POST", values: ["platform": "ios", "token": token])
        return true
    }

    /// Forget this device's push address. Called when PushKit invalidates a token, so a call
    /// never tries an address that can no longer ring.
    @discardableResult
    func clearPushEndpoint() async -> Bool {
        (try? await request("/api/v1/devices/push", method: "DELETE")) != nil
    }

    /// Redeem a wake-up nonce for the call that is ringing for this account.
    ///
    /// Returns the call id *and* the invitation: a phone that was woken was asleep when the hub
    /// queued `invite`, so the claim response is the only copy of it that device will ever get.
    ///
    /// The server burns the nonce in the same statement that reads it, so a second claim — a
    /// replay, or another device racing the same payload — is a 404 by design. That 404 is
    /// surfaced as `noInvitation`, which the ringer treats as "end the reported call".
    func claimRing(nonce: String) async throws -> (callID: UUID, invitation: SereinCallHubEvent?) {
        guard nonce.range(of: #"^[A-Za-z0-9_-]{22}$"#, options: .regularExpression) != nil else {
            throw SereinRingClaimError.noInvitation
        }
        let data: Data
        do {
            data = try await request("/api/v1/push/ring/claim", method: "POST", values: ["nonce": nonce])
        } catch let error as NSError where error.domain == "SereinAPI" {
            if error.code == 401 { throw SereinRingClaimError.notSignedIn }
            if error.code == 404 || error.code == 410 { throw SereinRingClaimError.noInvitation }
            throw error
        }
        guard let reply = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let text = reply["call_id"] as? String,
              let callID = UUID(uuidString: text) else {
            // A 200 without a call id is a wake-up that arrived after the call ended. Silence is
            // the correct presentation; showing anything would be a phantom ring.
            throw SereinRingClaimError.noInvitation
        }
        // The invitation is validated by the same parser the live hub path uses, so a woken
        // device cannot be fed a shape a connected device would have rejected.
        let invitation = (reply["invitation"] as? [String: Any]).flatMap {
            try? SereinCallSessionControl.validateInvitation($0)
        }
        return (callID, invitation)
    }
}
