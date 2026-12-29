package io.horizontalsystems.xrpkit.transaction

import io.horizontalsystems.hdwalletkit.Mnemonic
import io.horizontalsystems.xrpkit.XrpKit
import io.horizontalsystems.xrpkit.crypto.EcdsaSignature
import io.horizontalsystems.xrpkit.crypto.Hashes
import io.horizontalsystems.xrpkit.crypto.hexToBytes
import io.horizontalsystems.xrpkit.crypto.toHex
import io.horizontalsystems.xrpkit.support.SignatureFixtures
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.math.BigInteger

class SignerTest {

    private val privateKey = BigInteger(1, "D78B9735C3F26501C7337B8A5727FD53A6EFDBC6AA55984F098488561F985E23".hexToBytes())
    private val otherPrivateKey = BigInteger(1, ByteArray(32) { 0x07 })

    @Test
    fun signatureMatchesRippleKeypairsFixture() = runBlocking {
        // ripple-keypairs test/fixtures/api.json, secp256k1: sign("test message") is
        // ECDSA over SHA-512Half of the message with RFC 6979 nonces, so it is reproducible
        val signer = Signer(privateKey)

        assertEquals("030D58EB48B4420B1F7B9DF55087E0E29FEF0E8468F9A6825B01CA2C361042D435", signer.publicKey.toHex())
        assertEquals("rU6K7V3Po4snVhBBaU29sesqs2qTQJWDw1", signer.accountId.address)
        assertEquals(signer.accountId.address, Signer.address(signer.publicKey))

        val digest = Hashes.sha512Half("test message".toByteArray(Charsets.US_ASCII))
        val compact = signer.sign(digest)
        assertEquals(64, compact.size)

        // the signer returns r | s, the kit DER-encodes it for TxnSignature
        val signature = EcdsaSignature.der(compact).toHex()
        assertEquals(
            "30440220583A91C95E54E6A651C47BEC22744E0B101E2C4060E7B08F6341657DAD9BC3EE02207D1489C7395DB0188D3A56A977ECBA54B36FA9371B40319655B1B4429E33EF2D",
            signature,
        )

        // deterministic
        assertArrayEquals(compact, signer.sign(digest))
    }

    // The kit used to DER-encode the signature with hdwalletkit's ECDSASignature. Encoding the
    // compact one itself must give the same bytes, whatever the lengths of r and s turn out to be.
    @Test
    fun derEncodingMatchesTheSignatureTheKitProducedBefore() = runBlocking {
        val signer = Signer(privateKey)
        val lengths = mutableSetOf<Int>()

        for (index in 0 until 300) {
            val digest = Hashes.sha512Half("message $index".toByteArray(Charsets.UTF_8))
            val compact = signer.sign(digest)
            val der = EcdsaSignature.der(compact)

            assertArrayEquals(SignatureFixtures.legacyDer(privateKey, digest), der)
            EcdsaSignature.validate(compact, digest, signer.publicKey)
            lengths.add(der.size)
        }

        assertTrue("both a padded and an unpadded r are covered: $lengths", lengths.containsAll(listOf(70, 71)))
    }

    @Test
    fun derEncodingStripsLeadingZerosAndPadsTheSignBit() {
        val r = byteArrayOf(0x00, 0x00, 0x7F) + ByteArray(29) { 0x11 }
        val s = byteArrayOf(0x80.toByte()) + ByteArray(31) { 0x22 }

        val expected = byteArrayOf(0x30, 0x43, 0x02, 0x1E, 0x7F) + ByteArray(29) { 0x11 } +
            byteArrayOf(0x02, 0x21, 0x00, 0x80.toByte()) + ByteArray(31) { 0x22 }
        assertArrayEquals(expected, EcdsaSignature.der(r + s))
    }

    @Test
    fun validationRejectsWhatDoesNotBelongToTheKeyOrTheDigest() = runBlocking {
        val signer = Signer(privateKey)
        val other = Signer(otherPrivateKey)
        val signedDigest = Hashes.sha512Half("test message".toByteArray(Charsets.UTF_8))
        val digest = signedDigest
        val compact = signer.sign(digest)

        fun error(compact: ByteArray, digest: ByteArray = signedDigest, publicKey: ByteArray = signer.publicKey): Class<out XrpKit.SignError>? = try {
            EcdsaSignature.validate(compact, digest, publicKey)
            null
        } catch (e: XrpKit.SignError) {
            e.javaClass
        }

        val invalidLength = XrpKit.SignError.InvalidSignatureLength::class.java
        val invalid = XrpKit.SignError.InvalidSignature::class.java

        assertNull(error(compact))

        assertEquals(invalidLength, error(compact.copyOf(63)))
        assertEquals("a recoverable 65-byte signature is not accepted", invalidLength, error(compact + byteArrayOf(0)))
        assertEquals(invalidLength, error(EcdsaSignature.der(compact)))
        assertEquals(invalidLength, error(ByteArray(0)))

        assertEquals("signed by another key", invalid, error(other.sign(digest)))
        assertEquals(invalid, error(compact, publicKey = other.publicKey))
        assertEquals("signed over other bytes", invalid, error(compact, digest = Hashes.sha512Half("another message".toByteArray())))

        // the same signature with s mirrored is valid ECDSA, and exactly what XRPL refuses
        assertEquals(invalid, error(SignatureFixtures.highS(compact)))

        val tampered = compact.copyOf().also { it[10] = (it[10].toInt() xor 0x01).toByte() }
        assertEquals(invalid, error(tampered))

        assertEquals(invalid, error(ByteArray(64)))
        assertEquals(invalid, error(compact.copyOfRange(0, 32) + ByteArray(32)))
        assertEquals(invalid, error(ByteArray(32) + compact.copyOfRange(32, 64)))
        assertEquals(invalid, error(ByteArray(64) { 0xFF.toByte() }))
        assertEquals("not a point on the curve", invalid, error(compact, publicKey = ByteArray(33) { 0x05 }.also { it[0] = 0x02 }))
        assertEquals(invalid, error(compact, publicKey = signer.publicKey.copyOf(32)))
        assertEquals("an ed25519 key", invalid, error(compact, publicKey = signer.publicKey.copyOf().also { it[0] = 0xED.toByte() }))
        assertEquals(invalid, error(compact, digest = digest.copyOf(31)))
    }

    @Test
    fun rejectsDigestOfWrongLength() {
        val signer = Signer(privateKey)

        for (count in listOf(31, 33)) {
            assertThrows(IllegalArgumentException::class.java) { runBlocking { signer.sign(ByteArray(count)) } }
        }
    }

    @Test
    fun addressOfPublicKeyRefusesAnInvalidKey() {
        val signer = Signer(privateKey)

        assertThrows(IllegalArgumentException::class.java) { Signer.address(signer.publicKey.copyOf(32)) }
        assertThrows(IllegalArgumentException::class.java) { Signer.address(ByteArray(65)) }
        assertThrows(IllegalArgumentException::class.java) { Signer.address(ByteArray(0)) }
        // The right length, but not a key
        assertThrows(IllegalArgumentException::class.java) { Signer.address(ByteArray(33)) }
        assertThrows(IllegalArgumentException::class.java) { Signer.address(ByteArray(33) { 0xED.toByte() }) }
        // x = 5 has no point on the curve
        assertThrows(IllegalArgumentException::class.java) { Signer.address(byteArrayOf(2) + ByteArray(31) + byteArrayOf(5)) }
        assertThrows(IllegalArgumentException::class.java) { Signer.address(byteArrayOf(4) + signer.publicKey.copyOfRange(1, 33)) }
    }

    @Test
    fun signErrorsAreReadable() {
        assertEquals("Signer returned a signature of the wrong length", XrpKit.SignError.InvalidSignatureLength().message)
        assertEquals("Signer returned an invalid signature", XrpKit.SignError.InvalidSignature().message)
    }

    @Test
    fun bip44DerivationIsDeterministic() {
        val words = "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about".split(" ")
        val seed = Mnemonic().toSeed(words)
        val address = Signer.accountId(seed).address
        // m/44'/144'/0'/0/0 with secp256k1; the same words give the same address in Ledger and Trust Wallet
        assertEquals(address, Signer(Signer.privateKey(seed)).accountId.address)
        @Suppress("DEPRECATION")
        assertEquals(address, Signer.getInstance(seed).accountId.address)
        assertEquals(address, Signer.address(Signer(Signer.privateKey(seed)).publicKey))
        assert(address.startsWith("r"))
        assertEquals(34, address.length)
    }
}
