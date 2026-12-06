import CryptoKit
import ExpoModulesCore
import Foundation
import Security

internal final class InvalidControlKeyTagException: GenericException<String> {
  override var reason: String {
    "Invalid control key tag: \(param)"
  }
}

internal final class ControlKeyOperationException: GenericException<String> {
  override var reason: String {
    param
  }
}

internal final class ControlKeyNotFoundException: GenericException<String> {
  override var reason: String {
    "Control key handle not found in iOS Keychain: \(param)"
  }
}

/// Non-extractable ECDSA P-256 signing module strictly backed by iOS Secure Enclave on
/// physical iOS devices (no software Keychain fallback on real devices). On iOS Simulator
/// (which lacks Secure Enclave hardware), a simulator-only `#if targetEnvironment(simulator)`
/// Keychain path is compiled exclusively for simulator builds. Private key bytes are never
/// exported to JS or external representations.
public final class CommonSwarmControlKeyModule: Module {
  private static let tagPrefix = "com.commonswarm.controlkey."
  private static let maxTagLength = 128
  private static let p256OrderN: [UInt8] = [
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84,
    0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
  ]

  public func definition() -> ModuleDefinition {
    Name("CommonSwarmControlKey")

    AsyncFunction("generateNonExtractableP256Key") { (tag: String) -> [String: Any] in
      return try self.generateNonExtractableP256Key(tag: tag)
    }

    AsyncFunction("getNonExtractableP256Key") { (tag: String) -> [String: Any]? in
      return try self.getNonExtractableP256Key(tag: tag)
    }

    AsyncFunction("signP256") { (tag: String, preimageBase64: String) -> String in
      return try self.signP256(tag: tag, preimageBase64: preimageBase64)
    }

    AsyncFunction("deleteKey") { (tag: String) -> Bool in
      return try self.deleteKey(tag: tag)
    }

    Function("getRandomBytes") { (count: Int) -> String in
      guard count > 0, count <= 65536 else {
        throw ControlKeyOperationException("Random byte count must be between 1 and 65536.")
      }
      var bytes = [UInt8](repeating: 0, count: count)
      let status = SecRandomCopyBytes(kSecRandomDefault, count, &bytes)
      guard status == errSecSuccess else {
        throw ControlKeyOperationException("SecRandomCopyBytes failed with OSStatus \(status).")
      }
      return Data(bytes).base64EncodedString()
    }

    AsyncFunction("verifyEd25519") { (publicKeyBase64: String, signatureBase64: String, messageBase64: String) -> Bool in
      guard let pubData = Data(base64Encoded: publicKeyBase64), pubData.count == 32,
            let sigData = Data(base64Encoded: signatureBase64), sigData.count == 64,
            let msgData = Data(base64Encoded: messageBase64)
      else {
        return false
      }
      do {
        let pubKey = try Curve25519.Signing.PublicKey(rawRepresentation: pubData)
        return pubKey.isValidSignature(sigData, for: msgData)
      } catch {
        return false
      }
    }
  }

  private func validatedTagData(_ tag: String) throws -> Data {
    guard tag.hasPrefix(Self.tagPrefix),
          tag.count > Self.tagPrefix.count,
          tag.count <= Self.maxTagLength
    else {
      throw InvalidControlKeyTagException("Tag must use the \(Self.tagPrefix) prefix and fit within \(Self.maxTagLength) chars.")
    }
    for scalar in tag.unicodeScalars {
      let v = scalar.value
      let isDigit = v >= 48 && v <= 57
      let isLower = v >= 97 && v <= 122
      let isPunct = v == 46 || v == 45 || v == 95 // '.', '-', '_'
      if !(isDigit || isLower || isPunct) {
        throw InvalidControlKeyTagException("Tag contains disallowed character.")
      }
    }
    guard let data = tag.data(using: .utf8) else {
      throw InvalidControlKeyTagException("Tag is not valid UTF-8.")
    }
    return data
  }

  private func generateNonExtractableP256Key(tag: String) throws -> [String: Any] {
    let tagData = try validatedTagData(tag)
    // Remove any superseded key under this exact scoped tag before creating a fresh handle.
    _ = try deleteKey(tag: tag)

    let (privateKey, backedByHardware) = try createPermanentP256Key(tagData: tagData)
    let publicKeyBase64Url = try exportUncompressedSec1PublicKeyBase64Url(privateKey: privateKey)

    return [
      "keyHandleRef": tag,
      "publicKeyP256": publicKeyBase64Url,
      "backedByHardware": backedByHardware,
    ]
  }

  private func createPermanentP256Key(tagData: Data) throws -> (SecKey, Bool) {
    #if !targetEnvironment(simulator)
    // Physical iOS devices strictly require hardware Secure Enclave keys; refuse any software
    // fallback in production device builds so private key material is hardware non-extractable.
    var accessError: Unmanaged<CFError>?
    guard let accessControl = SecAccessControlCreateWithFlags(
      kCFAllocatorDefault,
      kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
      .privateKeyUsage,
      &accessError
    ) else {
      let cfErr = accessError?.takeRetainedValue()
      let message = cfErr.map { String(describing: $0) } ?? "unknown access control error"
      throw ControlKeyOperationException("Failed to create Secure Enclave access control: \(message)")
    }
    let seAttributes: [String: Any] = [
      kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
      kSecAttrKeySizeInBits as String: 256,
      kSecAttrTokenID as String: kSecAttrTokenIDSecureEnclave,
      kSecPrivateKeyAttrs as String: [
        kSecAttrIsPermanent as String: true,
        kSecAttrApplicationTag as String: tagData,
        kSecAttrAccessControl as String: accessControl,
      ],
    ]
    var seError: Unmanaged<CFError>?
    guard let seKey = SecKeyCreateRandomKey(seAttributes as CFDictionary, &seError) else {
      let cfErr = seError?.takeRetainedValue()
      let message = cfErr.map { String(describing: $0) } ?? "unknown Secure Enclave error"
      throw ControlKeyOperationException(
        "Secure Enclave ECDSA P-256 key generation is required on iOS devices and failed (software fallback is refused): \(message)"
      )
    }
    return (seKey, true)
    #else
    // iOS Simulator only (compile-time excluded from all physical iOS device binaries):
    // Simulator has no Secure Enclave hardware, so use a permanent device-only Keychain key.
    let kcAttributes: [String: Any] = [
      kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
      kSecAttrKeySizeInBits as String: 256,
      kSecPrivateKeyAttrs as String: [
        kSecAttrIsPermanent as String: true,
        kSecAttrApplicationTag as String: tagData,
        kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
      ],
    ]
    var kcError: Unmanaged<CFError>?
    guard let kcKey = SecKeyCreateRandomKey(kcAttributes as CFDictionary, &kcError) else {
      let cfErr = kcError?.takeRetainedValue()
      let message = cfErr.map { String(describing: $0) } ?? "unknown Keychain error"
      throw ControlKeyOperationException("Failed to generate Simulator Keychain ECDSA P-256 key: \(message)")
    }
    return (kcKey, false)
    #endif
  }

  private func getNonExtractableP256Key(tag: String) throws -> [String: Any]? {
    let tagData = try validatedTagData(tag)
    var query: [String: Any] = [
      kSecClass as String: kSecClassKey,
      kSecAttrApplicationTag as String: tagData,
      kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
      kSecAttrKeyClass as String: kSecAttrKeyClassPrivate,
      kSecReturnRef as String: true,
      kSecReturnAttributes as String: true,
    ]
    #if !targetEnvironment(simulator)
    query[kSecAttrTokenID as String] = kSecAttrTokenIDSecureEnclave
    #endif
    var item: CFTypeRef?
    let status = SecItemCopyMatching(query as CFDictionary, &item)
    if status == errSecItemNotFound {
      return nil
    }
    guard status == errSecSuccess,
          let dict = item as? [String: Any],
          let rawRef = dict[kSecValueRef as String],
          CFGetTypeID(rawRef as CFTypeRef) == SecKeyGetTypeID()
    else {
      throw ControlKeyOperationException("Failed to load iOS Keychain control key (OSStatus \(status)).")
    }
    let privateKey = rawRef as! SecKey
    let tokenId = dict[kSecAttrTokenID as String] as? String
    let backedByHardware = tokenId == (kSecAttrTokenIDSecureEnclave as String)
    #if !targetEnvironment(simulator)
    guard backedByHardware else {
      throw ControlKeyOperationException("Refused non-Secure-Enclave control key on physical iOS device.")
    }
    #endif
    let publicKeyBase64Url = try exportUncompressedSec1PublicKeyBase64Url(privateKey: privateKey)

    return [
      "keyHandleRef": tag,
      "publicKeyP256": publicKeyBase64Url,
      "backedByHardware": backedByHardware,
    ]
  }

  private func signP256(tag: String, preimageBase64: String) throws -> String {
    let tagData = try validatedTagData(tag)
    guard let preimageData = Data(base64Encoded: preimageBase64, options: []) else {
      throw ControlKeyOperationException("Invalid base64 preimage passed to signP256.")
    }

    var query: [String: Any] = [
      kSecClass as String: kSecClassKey,
      kSecAttrApplicationTag as String: tagData,
      kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
      kSecAttrKeyClass as String: kSecAttrKeyClassPrivate,
      kSecReturnRef as String: true,
    ]
    #if !targetEnvironment(simulator)
    query[kSecAttrTokenID as String] = kSecAttrTokenIDSecureEnclave
    #endif
    var item: CFTypeRef?
    let status = SecItemCopyMatching(query as CFDictionary, &item)
    if status == errSecItemNotFound {
      throw ControlKeyNotFoundException(tag)
    }
    guard status == errSecSuccess,
          let rawRef = item,
          CFGetTypeID(rawRef) == SecKeyGetTypeID()
    else {
      throw ControlKeyOperationException("Failed to retrieve Keychain key for signing (OSStatus \(status)).")
    }
    let privateKey = rawRef as! SecKey
    let algorithm: SecKeyAlgorithm = .ecdsaSignatureMessageX962SHA256
    guard SecKeyIsAlgorithmSupported(privateKey, .sign, algorithm) else {
      throw ControlKeyOperationException("ECDSA P-256 SHA-256 signing is unsupported for this Keychain handle.")
    }

    var signError: Unmanaged<CFError>?
    guard let derSignature = SecKeyCreateSignature(privateKey, algorithm, preimageData as CFData, &signError) as Data? else {
      let cfErr = signError?.takeRetainedValue()
      let message = cfErr.map { String(describing: $0) } ?? "unknown signing error"
      throw ControlKeyOperationException("iOS Keychain ECDSA P-256 signing failed: \(message)")
    }

    let p1363 = try Self.derEcdsaToP1363(derSignature)
    return Self.base64UrlEncode(p1363)
  }

  private func deleteKey(tag: String) throws -> Bool {
    let tagData = try validatedTagData(tag)
    let query: [String: Any] = [
      kSecClass as String: kSecClassKey,
      kSecAttrApplicationTag as String: tagData,
      kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
      kSecAttrKeyClass as String: kSecAttrKeyClassPrivate,
    ]
    let status = SecItemDelete(query as CFDictionary)
    if status == errSecSuccess {
      return true
    }
    if status == errSecItemNotFound {
      return false
    }
    throw ControlKeyOperationException("Failed to delete iOS Keychain control key (OSStatus \(status)).")
  }

  private func exportUncompressedSec1PublicKeyBase64Url(privateKey: SecKey) throws -> String {
    guard let publicKey = SecKeyCopyPublicKey(privateKey) else {
      throw ControlKeyOperationException("Failed to derive public key from Keychain private key handle.")
    }
    var exportError: Unmanaged<CFError>?
    guard let rawPublicKey = SecKeyCopyExternalRepresentation(publicKey, &exportError) as Data? else {
      let cfErr = exportError?.takeRetainedValue()
      let message = cfErr.map { String(describing: $0) } ?? "unknown export error"
      throw ControlKeyOperationException("Failed to export uncompressed P-256 public key: \(message)")
    }
    guard rawPublicKey.count == 65, rawPublicKey.first == 0x04 else {
      throw ControlKeyOperationException("Expected 65-byte uncompressed SEC1 P-256 public key, got \(rawPublicKey.count) bytes.")
    }
    return Self.base64UrlEncode(rawPublicKey)
  }

  private static func base64UrlEncode(_ data: Data) -> String {
    return data.base64EncodedString()
      .replacingOccurrences(of: "+", with: "-")
      .replacingOccurrences(of: "/", with: "_")
      .replacingOccurrences(of: "=", with: "")
  }

  /// Strictly parse canonical ASN.1 DER `Ecdsa-Sig-Value` `(r, s)` into a 64-byte IEEE P1363 signature.
  private static func derEcdsaToP1363(_ der: Data) throws -> Data {
    let bytes = [UInt8](der)
    guard bytes.count >= 8, bytes[0] == 0x30 else {
      throw ControlKeyOperationException("Malformed DER ECDSA signature: expected SEQUENCE header.")
    }
    let seqLen = Int(bytes[1])
    guard seqLen < 0x80, 2 + seqLen == bytes.count else {
      throw ControlKeyOperationException("Malformed DER ECDSA signature: invalid SEQUENCE length or trailing bytes.")
    }

    var offset = 2
    let r = try parseDerInteger32(bytes, offset: &offset)
    let s = try parseDerInteger32(bytes, offset: &offset)
    guard offset == bytes.count else {
      throw ControlKeyOperationException("Malformed DER ECDSA signature: unexpected trailing bytes inside SEQUENCE.")
    }

    var out = Data(capacity: 64)
    out.append(contentsOf: r)
    out.append(contentsOf: s)
    return out
  }

  private static func parseDerInteger32(_ bytes: [UInt8], offset: inout Int) throws -> [UInt8] {
    guard offset + 2 <= bytes.count, bytes[offset] == 0x02 else {
      throw ControlKeyOperationException("Malformed DER ECDSA signature: expected INTEGER tag.")
    }
    let intLen = Int(bytes[offset + 1])
    guard intLen > 0, intLen < 0x80, offset + 2 + intLen <= bytes.count else {
      throw ControlKeyOperationException("Malformed DER ECDSA signature: invalid INTEGER length.")
    }
    let start = offset + 2
    let end = start + intLen
    offset = end

    // Reject negative integers.
    if (bytes[start] & 0x80) != 0 {
      throw ControlKeyOperationException("Malformed DER ECDSA signature: negative INTEGER component.")
    }
    // Reject non-minimal leading 0x00 padding.
    if intLen > 1 && bytes[start] == 0x00 && (bytes[start + 1] & 0x80) == 0 {
      throw ControlKeyOperationException("Malformed DER ECDSA signature: non-minimal INTEGER encoding.")
    }

    let magStart = bytes[start] == 0x00 ? start + 1 : start
    let magLen = end - magStart
    guard magLen >= 1, magLen <= 32 else {
      throw ControlKeyOperationException("Malformed DER ECDSA signature: INTEGER magnitude out of P-256 range.")
    }

    var fixed = [UInt8](repeating: 0, count: 32)
    let destOffset = 32 - magLen
    for i in 0..<magLen {
      fixed[destOffset + i] = bytes[magStart + i]
    }

    // Reject zero or >= P-256 order n.
    guard fixed.contains(where: { $0 != 0 }), isStrictlyLessThanOrderN(fixed) else {
      throw ControlKeyOperationException("Malformed DER ECDSA signature: scalar outside [1, n - 1].")
    }
    return fixed
  }

  private static func isStrictlyLessThanOrderN(_ scalar: [UInt8]) -> Bool {
    for i in 0..<32 {
      if scalar[i] < p256OrderN[i] { return true }
      if scalar[i] > p256OrderN[i] { return false }
    }
    return false
  }
}
