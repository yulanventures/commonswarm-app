package com.commonswarm.controlkey

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import android.util.Base64
import expo.modules.kotlin.exception.CodedException
import expo.modules.kotlin.modules.Module
import expo.modules.kotlin.modules.ModuleDefinition
import java.math.BigInteger
import java.security.KeyFactory
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.SecureRandom
import java.security.Signature
import java.security.interfaces.ECPublicKey
import java.security.spec.ECGenParameterSpec

internal class ControlKeyException(message: String, cause: Throwable? = null) :
  CodedException(message, cause)

/**
 * Non-extractable ECDSA P-256 signing module backed by AndroidKeyStore
 * (StrongBox attempted first on API 28+, falling back cleanly to TEE/Keystore).
 * Private key material never leaves AndroidKeyStore.
 */
class CommonSwarmControlKeyModule : Module() {
  override fun definition() = ModuleDefinition {
    Name("CommonSwarmControlKey")

    AsyncFunction("generateNonExtractableP256Key") { tag: String ->
      generateNonExtractableP256Key(tag)
    }

    AsyncFunction("getNonExtractableP256Key") { tag: String ->
      getNonExtractableP256Key(tag)
    }

    AsyncFunction("signP256") { tag: String, preimageBase64: String ->
      signP256(tag, preimageBase64)
    }

    AsyncFunction("deleteKey") { tag: String ->
      deleteKey(tag)
    }

    Function("getRandomBytes") { count: Int ->
      if (count <= 0 || count > 65536) {
        throw ControlKeyException("Random byte count must be between 1 and 65536.")
      }
      val bytes = ByteArray(count)
      SecureRandom().nextBytes(bytes)
      Base64.encodeToString(bytes, Base64.NO_WRAP)
    }
  }

  private fun validateTag(tag: String) {
    if (!tag.startsWith(TAG_PREFIX) || tag.length <= TAG_PREFIX.length || tag.length > MAX_TAG_LENGTH) {
      throw ControlKeyException("Invalid control key tag: must use $TAG_PREFIX prefix and fit within $MAX_TAG_LENGTH chars.")
    }
    for (ch in tag) {
      val ok = (ch in '0'..'9') || (ch in 'a'..'z') || ch == '.' || ch == '-' || ch == '_'
      if (!ok) {
        throw ControlKeyException("Invalid control key tag: disallowed character.")
      }
    }
  }

  private fun loadKeyStore(): KeyStore {
    return KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
  }

  private fun generateKeyPair(tag: String, useStrongBox: Boolean): KeyPair {
    val generator = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, ANDROID_KEYSTORE)
    val builder = KeyGenParameterSpec.Builder(tag, KeyProperties.PURPOSE_SIGN)
      .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
      .setDigests(KeyProperties.DIGEST_SHA256)
    if (useStrongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
      builder.setIsStrongBoxBacked(true)
    }
    generator.initialize(builder.build())
    return generator.generateKeyPair()
  }

  private fun generateNonExtractableP256Key(tag: String): Map<String, Any> {
    validateTag(tag)
    val keyStore = loadKeyStore()
    if (keyStore.containsAlias(tag)) {
      keyStore.deleteEntry(tag)
    }

    val keyPair = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
      try {
        generateKeyPair(tag, useStrongBox = true)
      } catch (_: StrongBoxUnavailableException) {
        if (keyStore.containsAlias(tag)) keyStore.deleteEntry(tag)
        generateKeyPair(tag, useStrongBox = false)
      } catch (_: Exception) {
        // Some devices throw ProviderException instead of StrongBoxUnavailableException.
        if (keyStore.containsAlias(tag)) keyStore.deleteEntry(tag)
        generateKeyPair(tag, useStrongBox = false)
      }
    } else {
      generateKeyPair(tag, useStrongBox = false)
    }

    val ecPublicKey = keyPair.public as? ECPublicKey
      ?: throw ControlKeyException("AndroidKeyStore generated a non-EC public key.")
    val sec1Pub = encodeUncompressedSec1PublicKey(ecPublicKey)
    val hardwareBacked = isHardwareBacked(keyPair.private)

    return mapOf(
      "keyHandleRef" to tag,
      "publicKeyP256" to base64UrlEncode(sec1Pub),
      "backedByHardware" to hardwareBacked
    )
  }

  private fun getNonExtractableP256Key(tag: String): Map<String, Any>? {
    validateTag(tag)
    val keyStore = loadKeyStore()
    if (!keyStore.containsAlias(tag)) {
      return null
    }
    val entry = keyStore.getEntry(tag, null) as? KeyStore.PrivateKeyEntry ?: return null
    val ecPublicKey = entry.certificate?.publicKey as? ECPublicKey
      ?: throw ControlKeyException("Stored AndroidKeyStore key is missing an EC public key.")
    val sec1Pub = encodeUncompressedSec1PublicKey(ecPublicKey)
    val hardwareBacked = isHardwareBacked(entry.privateKey)

    return mapOf(
      "keyHandleRef" to tag,
      "publicKeyP256" to base64UrlEncode(sec1Pub),
      "backedByHardware" to hardwareBacked
    )
  }

  private fun signP256(tag: String, preimageBase64: String): String {
    validateTag(tag)
    val preimageBytes = decodeStrictBase64(preimageBase64)
    val keyStore = loadKeyStore()
    val entry = keyStore.getEntry(tag, null) as? KeyStore.PrivateKeyEntry
      ?: throw ControlKeyException("Control key handle not found in AndroidKeyStore: $tag")

    val signature = Signature.getInstance("SHA256withECDSA")
    signature.initSign(entry.privateKey)
    signature.update(preimageBytes)
    val derSignature = signature.sign()
    val p1363 = derEcdsaToP1363(derSignature)
    return base64UrlEncode(p1363)
  }

  private fun deleteKey(tag: String): Boolean {
    validateTag(tag)
    val keyStore = loadKeyStore()
    if (!keyStore.containsAlias(tag)) {
      return false
    }
    keyStore.deleteEntry(tag)
    return true
  }

  private fun isHardwareBacked(privateKey: PrivateKey): Boolean {
    return try {
      val factory = KeyFactory.getInstance(privateKey.algorithm, ANDROID_KEYSTORE)
      val keyInfo = factory.getKeySpec(privateKey, KeyInfo::class.java)
      if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
        keyInfo.securityLevel == KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT ||
          keyInfo.securityLevel == KeyProperties.SECURITY_LEVEL_STRONGBOX
      } else {
        @Suppress("DEPRECATION")
        keyInfo.isInsideSecureHardware
      }
    } catch (_: Exception) {
      false
    }
  }

  private fun encodeUncompressedSec1PublicKey(publicKey: ECPublicKey): ByteArray {
    val point = publicKey.w
    val x = bigIntToFixed32Bytes(point.affineX)
    val y = bigIntToFixed32Bytes(point.affineY)
    val out = ByteArray(65)
    out[0] = 0x04
    System.arraycopy(x, 0, out, 1, 32)
    System.arraycopy(y, 0, out, 33, 32)
    return out
  }

  private fun bigIntToFixed32Bytes(value: BigInteger): ByteArray {
    if (value.signum() < 0) {
      throw ControlKeyException("EC public key coordinate must be non-negative.")
    }
    val raw = value.toByteArray()
    val magStart = if (raw.size > 1 && raw[0] == 0.toByte()) 1 else 0
    val magLen = raw.size - magStart
    if (magLen > 32) {
      throw ControlKeyException("EC public key coordinate exceeds 32 bytes for P-256.")
    }
    val out = ByteArray(32)
    System.arraycopy(raw, magStart, out, 32 - magLen, magLen)
    return out
  }

  private fun decodeStrictBase64(input: String): ByteArray {
    if (input.isEmpty()) return ByteArray(0)
    if (input.length % 4 != 0 || !STRICT_BASE64_REGEX.matches(input)) {
      throw ControlKeyException("Invalid base64 preimage passed to signP256.")
    }
    return try {
      Base64.decode(input, Base64.DEFAULT)
    } catch (err: IllegalArgumentException) {
      throw ControlKeyException("Failed to decode base64 preimage.", err)
    }
  }

  private fun base64UrlEncode(bytes: ByteArray): String {
    return Base64.encodeToString(bytes, Base64.URL_SAFE or Base64.NO_PADDING or Base64.NO_WRAP)
  }

  private fun derEcdsaToP1363(der: ByteArray): ByteArray {
    if (der.size < 8 || (der[0].toInt() and 0xff) != 0x30) {
      throw ControlKeyException("Malformed DER ECDSA signature: expected SEQUENCE header.")
    }
    val seqLen = der[1].toInt() and 0xff
    if (seqLen >= 0x80 || 2 + seqLen != der.size) {
      throw ControlKeyException("Malformed DER ECDSA signature: invalid SEQUENCE length or trailing bytes.")
    }

    val cursor = intArrayOf(2)
    val r = parseDerInteger32(der, cursor)
    val s = parseDerInteger32(der, cursor)
    if (cursor[0] != der.size) {
      throw ControlKeyException("Malformed DER ECDSA signature: unexpected trailing bytes inside SEQUENCE.")
    }

    val out = ByteArray(64)
    System.arraycopy(r, 0, out, 0, 32)
    System.arraycopy(s, 0, out, 32, 32)
    return out
  }

  private fun parseDerInteger32(der: ByteArray, cursor: IntArray): ByteArray {
    val offset = cursor[0]
    if (offset + 2 > der.size || (der[offset].toInt() and 0xff) != 0x02) {
      throw ControlKeyException("Malformed DER ECDSA signature: expected INTEGER tag.")
    }
    val intLen = der[offset + 1].toInt() and 0xff
    if (intLen <= 0 || intLen >= 0x80 || offset + 2 + intLen > der.size) {
      throw ControlKeyException("Malformed DER ECDSA signature: invalid INTEGER length.")
    }
    val start = offset + 2
    val end = start + intLen
    cursor[0] = end

    val firstByte = der[start].toInt() and 0xff
    if ((firstByte and 0x80) != 0) {
      throw ControlKeyException("Malformed DER ECDSA signature: negative INTEGER component.")
    }
    if (intLen > 1 && firstByte == 0x00 && ((der[start + 1].toInt() and 0x80) == 0)) {
      throw ControlKeyException("Malformed DER ECDSA signature: non-minimal INTEGER encoding.")
    }

    val magStart = if (firstByte == 0x00) start + 1 else start
    val magLen = end - magStart
    if (magLen < 1 || magLen > 32) {
      throw ControlKeyException("Malformed DER ECDSA signature: INTEGER magnitude out of P-256 range.")
    }

    val fixed = ByteArray(32)
    System.arraycopy(der, magStart, fixed, 32 - magLen, magLen)

    var allZero = true
    for (b in fixed) {
      if (b != 0.toByte()) {
        allZero = false
        break
      }
    }
    if (allZero || !isStrictlyLessThanOrderN(fixed)) {
      throw ControlKeyException("Malformed DER ECDSA signature: scalar outside [1, n - 1].")
    }
    return fixed
  }

  private fun isStrictlyLessThanOrderN(scalar: ByteArray): Boolean {
    for (i in 0 until 32) {
      val a = scalar[i].toInt() and 0xff
      val b = P256_ORDER_N[i]
      if (a < b) return true
      if (a > b) return false
    }
    return false
  }

  companion object {
    private const val ANDROID_KEYSTORE = "AndroidKeyStore"
    private const val TAG_PREFIX = "com.commonswarm.controlkey."
    private const val MAX_TAG_LENGTH = 128
    private val STRICT_BASE64_REGEX = Regex("^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$")
    private val P256_ORDER_N = intArrayOf(
      0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00,
      0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
      0xbc, 0xe6, 0xfa, 0xad, 0xa7, 0x17, 0x9e, 0x84,
      0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51
    )
  }
}
