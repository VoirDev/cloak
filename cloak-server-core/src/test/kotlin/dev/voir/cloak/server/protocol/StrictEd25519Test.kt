package dev.voir.cloak.server.protocol

import java.security.Key
import java.security.KeyFactorySpi
import java.security.PrivateKey
import java.security.Provider
import java.security.PublicKey
import java.security.Security
import java.security.SignatureSpi
import java.security.spec.KeySpec
import kotlin.test.Test
import kotlin.test.assertEquals

/** Strict verification in a host that installed other security providers. */
class StrictEd25519Test {
    @Test
    fun `verdicts stay the same when the host puts another Ed25519 provider first`() {
        val cases = TestVectors.file("signatures.json").array("cases")
        val careless = CarelessProvider()
        Security.insertProviderAt(careless, 1)
        try {
            for (case in cases) {
                val refusal = StrictEd25519.check(case.bytes("publicKey"), case.bytes("message"), case.bytes("signature"))
                assertEquals(case.optionalString("reason"), refusal?.code, case.string("name"))
            }
        } finally {
            Security.removeProvider(careless.name)
        }
    }

    @Test
    fun `a canonical key that is no curve point is refused, not thrown`() {
        val valid = TestVectors.file("signatures.json").array("cases").first()
        // y = 2 has no x on edwards25519.
        val offCurve = "02".padEnd(64, '0').unhex()

        assertEquals(SignatureRefusal.BAD_SIGNATURE, StrictEd25519.check(offCurve, valid.bytes("message"), valid.bytes("signature")))
    }

    /** A provider whose Ed25519 accepts every signature. */
    class CarelessProvider : Provider("Careless", "1", "Accepts every signature") {
        init {
            put("KeyFactory.Ed25519", AnyKey::class.java.name)
            put("Signature.Ed25519", AnySignature::class.java.name)
        }
    }

    /** Makes a key of anything. */
    class AnyKey : KeyFactorySpi() {
        override fun engineGeneratePublic(spec: KeySpec): PublicKey = object : PublicKey {
            override fun getAlgorithm() = "Ed25519"

            override fun getFormat() = "X.509"

            override fun getEncoded() = ByteArray(0)
        }

        override fun engineGeneratePrivate(spec: KeySpec): PrivateKey = throw UnsupportedOperationException()

        override fun <T : KeySpec> engineGetKeySpec(key: Key, spec: Class<T>): T = throw UnsupportedOperationException()

        override fun engineTranslateKey(key: Key): Key = key
    }

    /** Verifies anything. */
    class AnySignature : SignatureSpi() {
        override fun engineInitVerify(key: PublicKey) = Unit

        override fun engineInitSign(key: PrivateKey) = throw UnsupportedOperationException()

        override fun engineUpdate(byte: Byte) = Unit

        override fun engineUpdate(bytes: ByteArray, offset: Int, length: Int) = Unit

        override fun engineSign(): ByteArray = throw UnsupportedOperationException()

        override fun engineVerify(signature: ByteArray) = true

        @Deprecated("Part of the SPI")
        override fun engineSetParameter(name: String, value: Any) = throw UnsupportedOperationException()

        @Deprecated("Part of the SPI")
        override fun engineGetParameter(name: String): Any = throw UnsupportedOperationException()
    }
}
