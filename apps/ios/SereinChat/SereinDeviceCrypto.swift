import CryptoKit
import Foundation
import Security

/// Built-in CryptoKit implementation of P-256/HKDF-SHA256/AES-GCM for
/// independent device-bound Layer 1 and Layer 2 chat keys. Private keys stay local.
final class SereinDeviceCrypto {
    private enum PrivateMaterial {
        case secure(SecureEnclave.P256.KeyAgreement.PrivateKey)
        case software(P256.KeyAgreement.PrivateKey)

        var publicKey: P256.KeyAgreement.PublicKey {
            switch self { case .secure(let key): return key.publicKey; case .software(let key): return key.publicKey }
        }
        func sharedSecret(with peer: P256.KeyAgreement.PublicKey) throws -> SharedSecret {
            switch self {
            case .secure(let key): return try key.sharedSecretFromKeyAgreement(with: peer)
            case .software(let key): return try key.sharedSecretFromKeyAgreement(with: peer)
            }
        }
        var persistedRepresentation: Data {
            switch self {
            case .secure(let key): return Data([1]) + key.dataRepresentation
            case .software(let key): return Data([0]) + key.rawRepresentation
            }
        }
    }

    private let privateMaterial: PrivateMaterial
    private static let fingerprintPrefix = Data("Serein ECDH P-256 public key v1\0".utf8)

    private init(_ privateMaterial: PrivateMaterial) { self.privateMaterial = privateMaterial }

    static func deleteAccountKeys(userID: String) throws {
        try SereinKeychain.delete(accountsWithPrefix: "device-key-v1:\(userID):")
        try SereinKeychain.delete(accountsWithPrefix: "device-layer2-key-v1:\(userID):")
        try SereinKeychain.delete(accountsWithPrefix: "device-signing-key-v1:\(userID):")
        try SereinKeychain.delete(accountsWithPrefix: "device-retired-key-v1:\(userID):")
    }
    static func loadOrCreateSigning(userID: String, deviceID: String) throws -> P256.Signing.PrivateKey {
        let account="device-signing-key-v1:\(userID):\(deviceID)"
        if let bytes=try SereinKeychain.read(account:account) { return try P256.Signing.PrivateKey(rawRepresentation:bytes) }
        let key=P256.Signing.PrivateKey();try SereinKeychain.write(key.rawRepresentation,account:account);return key
    }
    static func signingPublicJWK(_ key:P256.Signing.PrivateKey)->[String:String] {
        let point=key.publicKey.x963Representation
        return ["kty":"EC","crv":"P-256","x":base64URL(point.subdata(in:1..<33)),"y":base64URL(point.subdata(in:33..<65))]
    }
    static func signingPublicSEC1(_ key: P256.Signing.PrivateKey) -> Data { key.publicKey.x963Representation }
    static func signCallHandshakeTranscript(_ key: P256.Signing.PrivateKey, canonicalTranscript: Data) throws -> Data {
        // Lifecycle envelopes are shorter than the complete endpoint transcript;
        // retain the shared Web/Android minimum while keeping a strict upper bound.
        guard canonicalTranscript.count >= 100, canonicalTranscript.count <= 4096 else { throw CryptoError.invalidEnvelope }
        return try key.signature(for: canonicalTranscript).derRepresentation
    }
    static func signDeviceKeyRotation(_ key:P256.Signing.PrivateKey,userID:String,deviceID:String,oldFingerprint:String,newFingerprint:String,timestamp:Int,epoch:Int)throws->String {
        let statement=try rotationStatement(userID:userID,deviceID:deviceID,oldFingerprint:oldFingerprint,newFingerprint:newFingerprint,timestamp:timestamp,epoch:epoch)
        return base64URL(try key.signature(for:statement).derRepresentation)
    }
    static func verifyDeviceKeyRotation(signingJWK:[String:Any],userID:String,deviceID:String,oldFingerprint:String,newFingerprint:String,timestamp:Int,epoch:Int,proof:String)->Bool {
        do { guard let x=signingJWK["x"] as? String,let y=signingJWK["y"] as? String,let xb=base64URLDecode(x),let yb=base64URLDecode(y),xb.count==32,yb.count==32,let signatureData=base64URLDecode(proof) else{return false};let publicKey=try P256.Signing.PublicKey(x963Representation:Data([4])+xb+yb);let signature=try P256.Signing.ECDSASignature(derRepresentation:signatureData);let statement=try rotationStatement(userID:userID,deviceID:deviceID,oldFingerprint:oldFingerprint,newFingerprint:newFingerprint,timestamp:timestamp,epoch:epoch);return publicKey.isValidSignature(signature,for:statement) } catch { return false }
    }
    private static func rotationStatement(userID:String,deviceID:String,oldFingerprint:String,newFingerprint:String,timestamp:Int,epoch:Int)throws->Data {
        guard timestamp>=1,epoch>=1,UUID(uuidString:userID) != nil,UUID(uuidString:deviceID) != nil,newFingerprint.range(of:#"^[0-9a-f]{64}$"#,options:.regularExpression) != nil,(oldFingerprint.isEmpty||oldFingerprint.range(of:#"^[0-9a-f]{64}$"#,options:.regularExpression) != nil) else{throw CryptoError.invalidPublicKey}
        return Data("SEREIN-DEVICE-KEY-ROTATION-V1\n\(userID.lowercased())\n\(deviceID.lowercased())\n\(oldFingerprint)\n\(newFingerprint)\n\(timestamp)\n\(epoch)\n".utf8)
    }
    static func stageRotatedKey(userID:String,deviceID:String,layer2:Bool,epoch:Int)throws->(SereinDeviceCrypto,Data?) {
        let purpose=layer2 ? "device-layer2-key-v1" : "device-key-v1",account="\(purpose):\(userID):\(deviceID)",old=try SereinKeychain.read(account:account)
        if let old { let retiredPrefix="device-retired-key-v1:\(userID):\(deviceID):\(layer2 ? "layer2" : "layer1"):";try SereinKeychain.write(old,account:retiredPrefix+String(epoch));try SereinKeychain.retainLatest(accountsWithPrefix:retiredPrefix,maximum:8) }
        let created:PrivateMaterial;if SecureEnclave.isAvailable,let secure=try? SecureEnclave.P256.KeyAgreement.PrivateKey(){created = .secure(secure)}else{created = .software(P256.KeyAgreement.PrivateKey())}
        try SereinKeychain.write(created.persistedRepresentation,account:account);return(SereinDeviceCrypto(created),old)
    }
    static func restoreKeyMaterial(_ data:Data?,userID:String,deviceID:String,layer2:Bool)throws {let purpose=layer2 ? "device-layer2-key-v1" : "device-key-v1",account="\(purpose):\(userID):\(deviceID)";if let data{try SereinKeychain.write(data,account:account)}else{try SereinKeychain.delete(account:account)}}
    static func loadOrCreate(userID: String, deviceID: String) throws -> SereinDeviceCrypto { try loadOrCreate(userID: userID, deviceID: deviceID, layer2: false) }
    static func loadOrCreateLayer2(userID: String, deviceID: String) throws -> SereinDeviceCrypto { try loadOrCreate(userID: userID, deviceID: deviceID, layer2: true) }
    private static func loadOrCreate(userID: String, deviceID: String, layer2: Bool) throws -> SereinDeviceCrypto {
        let purpose = layer2 ? "device-layer2-key-v1" : "device-key-v1"
        let account = "\(purpose):\(userID):\(deviceID)"
        if let stored = try SereinKeychain.read(account: account), let first = stored.first {
            let representation = Data(stored.dropFirst())
            if first == 1, SecureEnclave.isAvailable {
                return SereinDeviceCrypto(.secure(try SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: representation)))
            }
            if first == 0 { return SereinDeviceCrypto(.software(try P256.KeyAgreement.PrivateKey(rawRepresentation: representation))) }
            throw CryptoError.storedKeyUnavailable
        }
        let created: PrivateMaterial
        if SecureEnclave.isAvailable, let secure = try? SecureEnclave.P256.KeyAgreement.PrivateKey() {
            created = .secure(secure)
        } else { created = .software(P256.KeyAgreement.PrivateKey()) }
        try SereinKeychain.write(created.persistedRepresentation, account: account)
        return SereinDeviceCrypto(created)
    }

    func publicJWK() -> [String: String] {
        let raw = privateMaterial.publicKey.rawRepresentation
        let x = raw.subdata(in: 1..<33), y = raw.subdata(in: 33..<65)
        return ["kty": "EC", "crv": "P-256", "x": Self.base64URL(x), "y": Self.base64URL(y)]
    }

    static func fingerprint(_ jwk: [String: Any]) throws -> String {
        guard jwk["kty"] as? String == "EC", jwk["crv"] as? String == "P-256",
              let xText = jwk["x"] as? String, let yText = jwk["y"] as? String,
              let x = base64URLDecode(xText), let y = base64URLDecode(yText), x.count == 32, y.count == 32 else {
            throw CryptoError.invalidPublicKey
        }
        return SHA256.hash(data: fingerprintPrefix + x + y).map { String(format: "%02x", $0) }.joined()
    }

    static func fingerprintBundle(layer1: [String: Any], layer2: [String: Any]) throws -> String {
        func coordinates(_ jwk: [String: Any]) throws -> Data {
            guard jwk["kty"] as? String == "EC", jwk["crv"] as? String == "P-256",
                  let xText = jwk["x"] as? String, let yText = jwk["y"] as? String,
                  let x = base64URLDecode(xText), let y = base64URLDecode(yText), x.count == 32, y.count == 32 else { throw CryptoError.invalidPublicKey }
            return x + y
        }
        let first = try coordinates(layer1)
        let second = try coordinates(layer2)
        let material = Data("Serein ECDH P-256 device key bundle v2\0".utf8) + first + second
        return SHA256.hash(data: material).map { String(format: "%02x", $0) }.joined()
    }

    func conversationKey(localUserID: String, localDeviceID: String, peerUserID: String,
                         peerDeviceID: String, peerJWK: [String: Any]) throws -> SymmetricKey {
        try deriveDevicePairKey(localUserID: localUserID, localDeviceID: localDeviceID, peerUserID: peerUserID, peerDeviceID: peerDeviceID, peerJWK: peerJWK, layer2: false)
    }
    func layer2ConversationKey(localUserID: String, localDeviceID: String, peerUserID: String,
                               peerDeviceID: String, peerJWK: [String: Any]) throws -> SymmetricKey {
        try deriveDevicePairKey(localUserID: localUserID, localDeviceID: localDeviceID, peerUserID: peerUserID, peerDeviceID: peerDeviceID, peerJWK: peerJWK, layer2: true)
    }
    func deriveHistorySyncKey(accountID:String,localDeviceID:String,peerDeviceID:String,peerJWK:[String:Any],mainDeviceID:String,childDeviceID:String,requestID:String,index:Int,count:Int)throws->SymmetricKey {
        guard (localDeviceID==mainDeviceID||localDeviceID==childDeviceID),(peerDeviceID==mainDeviceID||peerDeviceID==childDeviceID),localDeviceID != peerDeviceID,index>=0,count>0,index<count,count<=128,let xText=peerJWK["x"] as? String,let yText=peerJWK["y"] as? String,let x=Self.base64URLDecode(xText),let y=Self.base64URLDecode(yText),x.count==32,y.count==32 else{throw CryptoError.invalidPublicKey}
        let peer=try P256.KeyAgreement.PublicKey(x963Representation:Data([4])+x+y),secret=try privateMaterial.sharedSecret(with:peer),devices=[mainDeviceID.lowercased(),childDeviceID.lowercased()].sorted(),scope="\(accountID.lowercased())|\(devices[0])|\(devices[1])",salt=Data(SHA256.hash(data:Data("serein-history-sync-salt-v1|\(scope)".utf8))),info=Data("serein-history-sync-key-v1|\(scope)|\(requestID.lowercased())|\(index)|\(count)".utf8)
        return secret.hkdfDerivedSymmetricKey(using:SHA256.self,salt:salt,sharedInfo:info,outputByteCount:32)
    }
    func encryptHistorySyncBatch(_ clear:Data,key:SymmetricKey,accountID:String,mainDeviceID:String,childDeviceID:String,requestID:String,index:Int,count:Int)throws->[String:Any] {
        guard clear.count<=480*1024 else{throw CryptoError.invalidEnvelope};let aad=try Self.historySyncAad(accountID,mainDeviceID,childDeviceID,requestID,index,count);let box=try AES.GCM.seal(clear,using:key,authenticating:aad);return ["version":1,"algorithm":"AES-256-GCM","iv":Self.base64URL(box.nonce.withUnsafeBytes{Data($0)}),"ciphertext":Self.base64URL(box.ciphertext+box.tag)]
    }
    func decryptHistorySyncBatch(_ envelope:[String:Any],key:SymmetricKey,accountID:String,mainDeviceID:String,childDeviceID:String,requestID:String,index:Int,count:Int)throws->Data {
        guard envelope["version"] as? Int==1,envelope["algorithm"] as? String=="AES-256-GCM",let ivText=envelope["iv"] as? String,let ciphertextText=envelope["ciphertext"] as? String,let iv=Self.base64URLDecode(ivText),let combined=Self.base64URLDecode(ciphertextText),iv.count==12,combined.count>=16,combined.count<=512*1024 else{throw CryptoError.invalidEnvelope}
        let box=try AES.GCM.SealedBox(nonce:AES.GCM.Nonce(data:iv),ciphertext:combined.dropLast(16),tag:combined.suffix(16));return try AES.GCM.open(box,using:key,authenticating:Self.historySyncAad(accountID,mainDeviceID,childDeviceID,requestID,index,count))
    }
    static func historySyncDigest(_ envelope:[String:Any])throws->String {let data=try JSONSerialization.data(withJSONObject:envelope,options:[.sortedKeys]);return SHA256.hash(data:data).map{String(format:"%02x",$0)}.joined()}
    private static func historySyncAad(_ accountID:String,_ mainDeviceID:String,_ childDeviceID:String,_ requestID:String,_ index:Int,_ count:Int)throws->Data {guard UUID(uuidString:accountID) != nil,UUID(uuidString:mainDeviceID) != nil,UUID(uuidString:childDeviceID) != nil,UUID(uuidString:requestID) != nil,mainDeviceID.lowercased() != childDeviceID.lowercased(),index>=0,count>0,index<count,count<=128 else{throw CryptoError.invalidEnvelope};/* Protocol: compact UTF-8 JSON array; fixed ASCII UUIDs and base-10 integers; field order is normative. */return try JSONSerialization.data(withJSONObject:["serein-history-sync-batch-v1",accountID.lowercased(),mainDeviceID.lowercased(),childDeviceID.lowercased(),requestID.lowercased(),index,count,1],options:[.fragmentsAllowed])}

    func ratchetBootstrapSecret(localUserID: String, localDeviceID: String, peerUserID: String,
                                peerDeviceID: String, peerJWK: [String: Any], purpose: String) throws -> Data {
        guard purpose == "layer1" || purpose == "layer2",
              let xText = peerJWK["x"] as? String, let yText = peerJWK["y"] as? String,
              let x = Self.base64URLDecode(xText), let y = Self.base64URLDecode(yText), x.count == 32, y.count == 32 else { throw CryptoError.invalidPublicKey }
        let peer = try P256.KeyAgreement.PublicKey(x963Representation: Data([4]) + x + y)
        let secret = try privateMaterial.sharedSecret(with: peer)
        let parties = ["\(localUserID):\(localDeviceID)", "\(peerUserID):\(peerDeviceID)"].sorted()
        let joined = parties.joined(separator: "|")
        let salt = Data(SHA256.hash(data: Data("Serein/\(purpose)/symmetric-ratchet-salt/v1|\(joined)".utf8)))
        let info = Data("Serein/\(purpose)/symmetric-ratchet-bootstrap/v1|\(joined)".utf8)
        let derived = secret.hkdfDerivedSymmetricKey(using: SHA256.self, salt: salt, sharedInfo: info, outputByteCount: 32)
        return derived.withUnsafeBytes { Data($0) }
    }
    private func deriveDevicePairKey(localUserID: String, localDeviceID: String, peerUserID: String,
                                     peerDeviceID: String, peerJWK: [String: Any], layer2: Bool) throws -> SymmetricKey {
        guard let xText = peerJWK["x"] as? String, let yText = peerJWK["y"] as? String,
              let x = Self.base64URLDecode(xText), let y = Self.base64URLDecode(yText), x.count == 32, y.count == 32 else {
            throw CryptoError.invalidPublicKey
        }
        let point = Data([4]) + x + y
        let peer = try P256.KeyAgreement.PublicKey(x963Representation: point)
        let secret = try privateMaterial.sharedSecret(with: peer)
        let parties = ["\(localUserID):\(localDeviceID)", "\(peerUserID):\(peerDeviceID)"].sorted()
        let context = parties.joined(separator: "|")
        let saltLabel = layer2 ? "serein-e2ee-layer2-salt-v1" : "serein-e2ee-salt-v1"
        let infoLabel = layer2 ? "serein-e2ee-layer2-session-v1" : "serein-e2ee-conversation-v1"
        let salt = Data(SHA256.hash(data: Data("\(saltLabel)|\(context)".utf8)))
        let info = Data("\(infoLabel)|\(context)".utf8)
        return secret.hkdfDerivedSymmetricKey(using: SHA256.self, salt: salt, sharedInfo: info, outputByteCount: 32)
    }

    func encryptMessage(_ content: [String: Any], key: SymmetricKey, conversationID: String, messageID: String,
                        senderUserID: String, senderDeviceID: String, recipientUserID: String, recipientDeviceID: String) throws -> [String: String] {
        let aad = Self.jsonArray(["serein-message-v1", conversationID, messageID, senderUserID, senderDeviceID, recipientUserID, recipientDeviceID])
        let clear = try JSONSerialization.data(withJSONObject: content)
        return try seal(clear, key: key, aad: aad)
    }

    func decryptMessage(iv: String, ciphertext: String, key: SymmetricKey, conversationID: String, messageID: String,
                        senderUserID: String, senderDeviceID: String, recipientUserID: String, recipientDeviceID: String) throws -> [String: Any] {
        let aad = Self.jsonArray(["serein-message-v1", conversationID, messageID, senderUserID, senderDeviceID, recipientUserID, recipientDeviceID])
        let clear = try open(iv: iv, ciphertext: ciphertext, key: key, aad: aad)
        guard let value = try JSONSerialization.jsonObject(with: clear) as? [String: Any] else { throw CryptoError.invalidEnvelope }
        return value
    }

    func encryptLayeredMessage(_ content: [String: Any], layer1Key: SymmetricKey, layer2Key: SymmetricKey,
                               conversationID: String, messageID: String, senderUserID: String, senderDeviceID: String,
                               recipientUserID: String, recipientDeviceID: String) throws -> [String: String] {
        let innerAAD = Self.jsonArray(["serein-message-layer1-v2", conversationID, messageID, senderUserID, senderDeviceID, recipientUserID, recipientDeviceID])
        let inner = try seal(JSONSerialization.data(withJSONObject: content), key: layer1Key, aad: innerAAD)
        let innerObject: [String: Any] = ["version": 1, "algorithm": "AES-256-GCM", "iv": inner["iv"]!, "ciphertext": inner["ciphertext"]!]
        let innerData = try JSONSerialization.data(withJSONObject: innerObject)
        let outerAAD = Self.jsonArray(["serein-message-layer2-v2", conversationID, messageID, senderUserID, senderDeviceID, recipientUserID, recipientDeviceID])
        let outer = try seal(innerData, key: layer2Key, aad: outerAAD)
        return ["version": "2", "algorithm": "SEREIN-LAYER2-AES-256-GCM", "iv": outer["iv"]!, "ciphertext": outer["ciphertext"]!]
    }

    func decryptLayeredMessage(iv: String, ciphertext: String, layer1Key: SymmetricKey, layer2Key: SymmetricKey, cryptoVersion: Int,
                               conversationID: String, messageID: String, senderUserID: String, senderDeviceID: String,
                               recipientUserID: String, recipientDeviceID: String) throws -> [String: Any] {
        if cryptoVersion == 1 { return try decryptMessage(iv: iv, ciphertext: ciphertext, key: layer1Key, conversationID: conversationID, messageID: messageID, senderUserID: senderUserID, senderDeviceID: senderDeviceID, recipientUserID: recipientUserID, recipientDeviceID: recipientDeviceID) }
        guard cryptoVersion == 2 else { throw CryptoError.invalidEnvelope }
        let outerAAD = Self.jsonArray(["serein-message-layer2-v2", conversationID, messageID, senderUserID, senderDeviceID, recipientUserID, recipientDeviceID])
        let outerData = try open(iv: iv, ciphertext: ciphertext, key: layer2Key, aad: outerAAD)
        guard let inner = try JSONSerialization.jsonObject(with: outerData) as? [String: Any],
              (inner["version"] as? Int) == 1, inner["algorithm"] as? String == "AES-256-GCM",
              let innerIV = inner["iv"] as? String, let innerCipher = inner["ciphertext"] as? String else { throw CryptoError.invalidEnvelope }
        let innerAAD = Self.jsonArray(["serein-message-layer1-v2", conversationID, messageID, senderUserID, senderDeviceID, recipientUserID, recipientDeviceID])
        let clear = try open(iv: innerIV, ciphertext: innerCipher, key: layer1Key, aad: innerAAD)
        guard let value = try JSONSerialization.jsonObject(with: clear) as? [String: Any] else { throw CryptoError.invalidEnvelope }
        return value
    }

    func encryptManifest(_ manifest: [String: Any], key: SymmetricKey, transferID: String, senderUserID: String,
                         senderDeviceID: String, recipientUserID: String, recipientDeviceID: String) throws -> [String: String] {
        let aad = Self.jsonArray(["serein-transfer-manifest-v1", transferID, senderUserID, senderDeviceID, recipientUserID, recipientDeviceID])
        return try seal(JSONSerialization.data(withJSONObject: manifest), key: key, aad: aad)
    }

    func decryptManifest(iv: String, ciphertext: String, key: SymmetricKey, transferID: String, senderUserID: String,
                         senderDeviceID: String, recipientUserID: String, recipientDeviceID: String) throws -> [String: Any] {
        let aad = Self.jsonArray(["serein-transfer-manifest-v1", transferID, senderUserID, senderDeviceID, recipientUserID, recipientDeviceID])
        let clear = try open(iv: iv, ciphertext: ciphertext, key: key, aad: aad)
        guard let value = try JSONSerialization.jsonObject(with: clear) as? [String: Any] else { throw CryptoError.invalidEnvelope }
        return value
    }
    func encryptManifestLayer2(_ innerEnvelope: [String: Any], key: SymmetricKey, transferID: String, senderUserID: String,
                              senderDeviceID: String, recipientUserID: String, recipientDeviceID: String) throws -> [String: String] {
        guard let innerIV = innerEnvelope["iv"] as? String, let innerCiphertext = innerEnvelope["ciphertext"] as? String else { throw CryptoError.invalidEnvelope }
        let normalized: [String: Any] = ["version": 1, "algorithm": "AES-256-GCM", "iv": innerIV, "ciphertext": innerCiphertext]
        let clear = try JSONSerialization.data(withJSONObject: normalized)
        guard clear.count <= 12_000 else { throw CryptoError.invalidEnvelope }
        let aad = Self.jsonArray(["serein-transfer-manifest-layer2-v1", transferID, senderUserID, senderDeviceID, recipientUserID, recipientDeviceID])
        let sealed = try seal(clear, key: key, aad: aad)
        return ["version": "2", "algorithm": "AES-256-GCM-LAYER2", "iv": sealed["iv"] ?? "", "ciphertext": sealed["ciphertext"] ?? ""]
    }
    func decryptManifestLayer2(iv: String, ciphertext: String, key: SymmetricKey, transferID: String, senderUserID: String,
                               senderDeviceID: String, recipientUserID: String, recipientDeviceID: String) throws -> [String: Any] {
        guard iv.utf8.count <= 24, ciphertext.utf8.count <= 16_024 else { throw CryptoError.invalidEnvelope }
        let aad = Self.jsonArray(["serein-transfer-manifest-layer2-v1", transferID, senderUserID, senderDeviceID, recipientUserID, recipientDeviceID])
        let clear = try open(iv: iv, ciphertext: ciphertext, key: key, aad: aad)
        guard let envelope = try JSONSerialization.jsonObject(with: clear) as? [String: Any],
              envelope["version"] as? Int == 1, envelope["algorithm"] as? String == "AES-256-GCM",
              envelope["iv"] is String, envelope["ciphertext"] is String else { throw CryptoError.invalidEnvelope }
        return envelope
    }

    static func randomKey() -> SymmetricKey { SymmetricKey(size: .bits256) }
    static func randomData(count: Int) throws -> Data {
        guard count > 0 else { return Data() }
        var bytes = [UInt8](repeating: 0, count: count)
        let status = SecRandomCopyBytes(kSecRandomDefault, count, &bytes)
        guard status == errSecSuccess else { throw NSError(domain: "SereinRandom", code: Int(status), userInfo: [NSLocalizedDescriptionKey: "Secure random generation failed."]) }
        return Data(bytes)
    }
    static func key(from data: Data) throws -> SymmetricKey { guard data.count == 32 else { throw CryptoError.invalidKey }; return SymmetricKey(data: data) }

    static func encryptChunk(_ clear: Data, key: SymmetricKey, noncePrefix: Data, index: Int, count: Int,
                             transferID: String, senderUserID: String, senderDeviceID: String, recipientUserID: String) throws -> Data {
        let aad = chunkAAD(transferID: transferID, senderUserID: senderUserID, senderDeviceID: senderDeviceID, recipientUserID: recipientUserID, index: index, count: count)
        return try encryptChunkLayer(clear, key: key, noncePrefix: noncePrefix, index: index, aad: aad)
    }

    static func decryptChunk(_ ciphertext: Data, key: SymmetricKey, noncePrefix: Data, index: Int, count: Int,
                             transferID: String, senderUserID: String, senderDeviceID: String, recipientUserID: String) throws -> Data {
        let aad = chunkAAD(transferID: transferID, senderUserID: senderUserID, senderDeviceID: senderDeviceID, recipientUserID: recipientUserID, index: index, count: count)
        return try decryptChunkLayer(ciphertext, key: key, noncePrefix: noncePrefix, index: index, aad: aad)
    }

    static func encryptChunkLayer2(_ clear: Data, layer1Key: SymmetricKey, layer2Key: SymmetricKey, layer1Prefix: Data, layer2Prefix: Data, index: Int, count: Int,
                                   transferID: String, senderUserID: String, senderDeviceID: String, recipientUserID: String) throws -> Data {
        let aad1 = chunkLayerAAD(layer: "layer1", transferID: transferID, senderUserID: senderUserID, senderDeviceID: senderDeviceID, recipientUserID: recipientUserID, index: index, count: count)
        let aad2 = chunkLayerAAD(layer: "layer2", transferID: transferID, senderUserID: senderUserID, senderDeviceID: senderDeviceID, recipientUserID: recipientUserID, index: index, count: count)
        var inner = try encryptChunkLayer(clear, key: layer1Key, noncePrefix: layer1Prefix, index: index, aad: aad1)
        defer { inner.resetBytes(in: 0..<inner.count) }
        return try encryptChunkLayer(inner, key: layer2Key, noncePrefix: layer2Prefix, index: index, aad: aad2)
    }

    static func decryptChunkLayer2(_ ciphertext: Data, layer1Key: SymmetricKey, layer2Key: SymmetricKey, layer1Prefix: Data, layer2Prefix: Data, index: Int, count: Int,
                                   transferID: String, senderUserID: String, senderDeviceID: String, recipientUserID: String) throws -> Data {
        let aad1 = chunkLayerAAD(layer: "layer1", transferID: transferID, senderUserID: senderUserID, senderDeviceID: senderDeviceID, recipientUserID: recipientUserID, index: index, count: count)
        let aad2 = chunkLayerAAD(layer: "layer2", transferID: transferID, senderUserID: senderUserID, senderDeviceID: senderDeviceID, recipientUserID: recipientUserID, index: index, count: count)
        var inner = try decryptChunkLayer(ciphertext, key: layer2Key, noncePrefix: layer2Prefix, index: index, aad: aad2)
        defer { inner.resetBytes(in: 0..<inner.count) }
        return try decryptChunkLayer(inner, key: layer1Key, noncePrefix: layer1Prefix, index: index, aad: aad1)
    }

    private static func encryptChunkLayer(_ clear: Data, key: SymmetricKey, noncePrefix: Data, index: Int, aad: Data) throws -> Data {
        let nonce = try chunkNonce(prefix: noncePrefix, index: index)
        let sealed = try AES.GCM.seal(clear, using: key, nonce: nonce, authenticating: aad)
        return sealed.ciphertext + sealed.tag
    }
    private static func decryptChunkLayer(_ ciphertext: Data, key: SymmetricKey, noncePrefix: Data, index: Int, aad: Data) throws -> Data {
        guard ciphertext.count >= 16 else { throw CryptoError.invalidEnvelope }
        let nonce = try chunkNonce(prefix: noncePrefix, index: index)
        let box = try AES.GCM.SealedBox(nonce: nonce, ciphertext: ciphertext.dropLast(16), tag: ciphertext.suffix(16))
        return try AES.GCM.open(box, using: key, authenticating: aad)
    }

    static func sha256Hex(_ data: Data) -> String { SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined() }
    static func base64URL(_ data: Data) -> String { data.base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_").replacingOccurrences(of: "=", with: "") }
    static func base64URLDecode(_ value: String) -> Data? {
        let raw = value.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        guard raw.range(of: "^[A-Za-z0-9+/]*={0,2}$", options: .regularExpression) != nil else { return nil }
        return Data(base64Encoded: raw + String(repeating: "=", count: (4 - raw.count % 4) % 4))
    }
    static func chunkAAD(transferID: String, senderUserID: String, senderDeviceID: String, recipientUserID: String, index: Int, count: Int) -> Data {
        jsonArray(["serein-transfer-chunk-v1", transferID, senderUserID, senderDeviceID, recipientUserID, index, count])
    }
    static func chunkLayerAAD(layer: String, transferID: String, senderUserID: String, senderDeviceID: String, recipientUserID: String, index: Int, count: Int) -> Data {
        precondition((layer == "layer1" || layer == "layer2") && index >= 0 && count > 0 && index < count)
        jsonArray(["serein-transfer-chunk-\(layer)-v2", transferID, senderUserID, senderDeviceID, recipientUserID, index, count])
    }

    private func seal(_ clear: Data, key: SymmetricKey, aad: Data) throws -> [String: String] {
        let nonce = try AES.GCM.Nonce(data: Self.randomData(count: 12))
        let sealed = try AES.GCM.seal(clear, using: key, nonce: nonce, authenticating: aad)
        return ["iv": Data(nonce).base64EncodedString(), "ciphertext": (sealed.ciphertext + sealed.tag).base64EncodedString()]
    }
    private func open(iv: String, ciphertext: String, key: SymmetricKey, aad: Data) throws -> Data {
        guard let nonceData = Data(base64Encoded: iv), nonceData.count == 12,
              let encrypted = Data(base64Encoded: ciphertext), encrypted.count >= 16 else { throw CryptoError.invalidEnvelope }
        let nonce = try AES.GCM.Nonce(data: nonceData)
        let box = try AES.GCM.SealedBox(nonce: nonce, ciphertext: encrypted.dropLast(16), tag: encrypted.suffix(16))
        return try AES.GCM.open(box, using: key, authenticating: aad)
    }
    private static func chunkNonce(prefix: Data, index: Int) throws -> AES.GCM.Nonce {
        guard prefix.count == 4, index >= 0, index <= Int(UInt32.max) else { throw CryptoError.invalidEnvelope }
        var number = UInt32(index).bigEndian
        let suffix = withUnsafeBytes(of: &number) { Data($0) }
        return try AES.GCM.Nonce(data: prefix + Data(repeating: 0, count: 4) + suffix)
    }
    private static func jsonArray(_ fields: [Any]) -> Data { (try? JSONSerialization.data(withJSONObject: fields, options: [.fragmentsAllowed])) ?? Data() }

    enum CryptoError: LocalizedError {
        case storedKeyUnavailable, invalidPublicKey, invalidKey, invalidEnvelope
        var errorDescription: String? {
            switch self {
            case .storedKeyUnavailable: return "This device's private key cannot be opened. Re-register this device instead of replacing the key silently."
            case .invalidPublicKey: return "The public device key is malformed."
            case .invalidKey: return "The cryptographic key has an invalid length."
            case .invalidEnvelope: return "The encrypted message or file is malformed or failed authentication."
            }
        }
    }
}

enum SereinKeychain {
    static func read(account: String) throws -> Data? {
        let query: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: "io.serein.chat.device-keys", kSecAttrAccount as String: account, kSecReturnData as String: true, kSecMatchLimit as String: kSecMatchLimitOne]
        var result: CFTypeRef?; let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let data = result as? Data else { throw NSError(domain: "SereinKeychain", code: Int(status), userInfo: [NSLocalizedDescriptionKey: "Protected device-key storage is unavailable."]) }
        return data
    }
    static func write(_ data: Data, account: String) throws {
        let query: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: "io.serein.chat.device-keys", kSecAttrAccount as String: account]
        let attrs: [String: Any] = [kSecValueData as String: data, kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly]
        let status = SecItemAdd((query.merging(attrs) { _, new in new }) as CFDictionary, nil)
        if status == errSecDuplicateItem {
            let update = SecItemUpdate(query as CFDictionary, attrs as CFDictionary)
            guard update == errSecSuccess else { throw NSError(domain: "SereinKeychain", code: Int(update), userInfo: [NSLocalizedDescriptionKey: "Protected device-key storage could not be updated."]) }
        } else if status != errSecSuccess { throw NSError(domain: "SereinKeychain", code: Int(status), userInfo: [NSLocalizedDescriptionKey: "Protected device-key storage could not be written."]) }
    }
    static func delete(account: String) throws {
        let query: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: "io.serein.chat.device-keys", kSecAttrAccount as String: account]
        let status = SecItemDelete(query as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else { throw NSError(domain: "SereinKeychain", code: Int(status), userInfo: [NSLocalizedDescriptionKey: "Account keys could not be fully removed from Keychain."]) }
    }
    static func retainLatest(accountsWithPrefix prefix:String,maximum:Int)throws {
        guard maximum>0 else{return};let query:[String:Any]=[kSecClass as String:kSecClassGenericPassword,kSecAttrService as String:"io.serein.chat.device-keys",kSecReturnAttributes as String:true,kSecMatchLimit as String:kSecMatchLimitAll];var result:CFTypeRef?;let status=SecItemCopyMatching(query as CFDictionary,&result);if status==errSecItemNotFound{return};guard status==errSecSuccess,let rows=result as? [[String:Any]] else{throw NSError(domain:"SereinKeychain",code:Int(status),userInfo:[NSLocalizedDescriptionKey:"Retired key retention limit could not be enforced."])};let names=rows.compactMap{$0[kSecAttrAccount as String] as? String}.filter{$0.hasPrefix(prefix)}.sorted{lhs,rhs in let l=Int(lhs.dropFirst(prefix.count)) ?? 0,r=Int(rhs.dropFirst(prefix.count)) ?? 0;return l<r};for name in names.prefix(max(0,names.count-maximum)){try delete(account:name)}
    }
    static func delete(accountsWithPrefix prefix: String) throws {
        let query: [String: Any] = [kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: "io.serein.chat.device-keys", kSecReturnAttributes as String: true, kSecMatchLimit as String: kSecMatchLimitAll]
        var result: CFTypeRef?; let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound { return }
        guard status == errSecSuccess, let rows = result as? [[String: Any]] else { throw NSError(domain: "SereinKeychain", code: Int(status), userInfo: [NSLocalizedDescriptionKey: "Account keys could not be listed for deletion."]) }
        for row in rows { if let account = row[kSecAttrAccount as String] as? String, account.hasPrefix(prefix) { try delete(account: account) } }
    }
}
