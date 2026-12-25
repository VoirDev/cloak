package dev.voir.cloak.server.protocol

import kotlinx.io.bytestring.ByteString
import java.math.BigInteger
import java.security.GeneralSecurityException
import java.security.KeyFactory
import java.security.Provider
import java.security.Security
import java.security.Signature
import java.security.spec.X509EncodedKeySpec

/**
 * Ed25519 verified strictly, as RFC 8032 §5.1.7 says, without ZIP-215 relaxations, so the server
 * refuses exactly the signatures every client refuses (`PROTOCOL.md` §2). The encoding checks run
 * first; the JDK's own Ed25519 then checks the equation. It is named, because a provider the host put
 * before it may accept what others refuse, such as the cofactored equation.
 */
internal object StrictEd25519 {
    /** The JDK provider whose Ed25519 checks the cofactorless equation. */
    private val PROVIDER: Provider =
        checkNotNull(Security.getProvider("SunEC")) { "Cloak verifies signatures with the JDK's SunEC provider, which is missing" }

    /** Order of the edwards25519 prime-order subgroup. */
    private val GROUP_ORDER: BigInteger =
        BigInteger.TWO.pow(252).add(BigInteger("27742317777372353535851937790883648493"))

    /** The edwards25519 field prime. */
    private val FIELD_PRIME: BigInteger = BigInteger.TWO.pow(255).subtract(BigInteger.valueOf(19))

    /** Encodings of the eight small-order points of edwards25519, as lowercase hex. */
    private val SMALL_ORDER_POINTS: Set<String> = setOf(
        "0100000000000000000000000000000000000000000000000000000000000000",
        "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "0000000000000000000000000000000000000000000000000000000000000080",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
        "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
        "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
    )

    /** DER prefix that turns a raw 32-byte Ed25519 key into an X.509 SubjectPublicKeyInfo. */
    private val SPKI_PREFIX = byteArrayOf(0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00)

    /**
     * Checks a signature blob strictly.
     *
     * @param publicKey Signer's raw 32-byte Ed25519 key.
     * @param message Canonical message that was signed.
     * @param signatureBlob `0x01 ‖ signature (64)`.
     * @return `null` when it verifies, otherwise why it is refused.
     */
    fun check(publicKey: ByteString, message: ByteString, signatureBlob: ByteString): SignatureRefusal? {
        if (signatureBlob.size != 65 || signatureBlob[0] != 1.toByte()) return SignatureRefusal.BAD_SIGNATURE
        refusal(publicKey)?.let { return it }
        val raw = signatureBlob.toByteArray(startIndex = 1)
        val r = raw.copyOfRange(0, 32)
        if (littleEndian(raw.copyOfRange(32, 64)) >= GROUP_ORDER || !isCanonicalPoint(r)) return SignatureRefusal.NON_CANONICAL_SIGNATURE
        if (isSmallOrder(r)) return SignatureRefusal.BAD_SIGNATURE
        return if (satisfiesEquation(publicKey, message, raw)) null else SignatureRefusal.BAD_SIGNATURE
    }

    /**
     * Why a public key is unusable as anyone's signing key. The server refuses such keys at
     * registration and key replacement.
     *
     * @param publicKey Raw Ed25519 public key.
     * @return `null` when usable, `non_canonical_key` when not 32 bytes or not canonical,
     *   `small_order_key` for a point of small order.
     */
    fun refusal(publicKey: ByteString): SignatureRefusal? {
        val point = publicKey.toByteArray()
        return when {
            point.size != 32 || !isCanonicalPoint(point) -> SignatureRefusal.NON_CANONICAL_KEY
            isSmallOrder(point) -> SignatureRefusal.SMALL_ORDER_KEY
            else -> null
        }
    }

    /** Whether the JDK accepts the signature; whatever it throws, as on a key off the curve, means no. */
    private fun satisfiesEquation(publicKey: ByteString, message: ByteString, signature: ByteArray): Boolean =
        try {
            val key = KeyFactory.getInstance("Ed25519", PROVIDER)
                .generatePublic(X509EncodedKeySpec(SPKI_PREFIX + publicKey.toByteArray()))
            Signature.getInstance("Ed25519", PROVIDER).run {
                initVerify(key)
                update(message.toByteArray())
                verify(signature)
            }
        } catch (_: GeneralSecurityException) {
            false
        } catch (_: RuntimeException) {
            false
        }

    /**
     * Whether a 32-byte encoding is canonical: `y` below the field prime, and no sign bit on a point
     * whose `x` is 0, which only `y` = 1 and `y` = p − 1 have (`PROTOCOL.md` §2).
     */
    private fun isCanonicalPoint(point: ByteArray): Boolean {
        val y = yCoordinate(point)
        val signed = point[31].toInt() and 0x80 != 0
        return y < FIELD_PRIME && !(signed && (y == BigInteger.ONE || y == FIELD_PRIME - BigInteger.ONE))
    }

    /** Whether a 32-byte encoding is a point of small order. */
    private fun isSmallOrder(point: ByteArray): Boolean =
        point.joinToString("") { "%02x".format(it) } in SMALL_ORDER_POINTS

    /** Reads bytes as a little-endian unsigned integer. */
    private fun littleEndian(bytes: ByteArray): BigInteger = BigInteger(1, bytes.reversedArray())

    /** The y coordinate of an encoded point: its little-endian value without the sign bit. */
    private fun yCoordinate(point: ByteArray): BigInteger = littleEndian(point).clearBit(255)
}
