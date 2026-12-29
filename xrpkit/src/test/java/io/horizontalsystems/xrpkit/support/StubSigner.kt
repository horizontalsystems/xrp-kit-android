package io.horizontalsystems.xrpkit.support

import io.horizontalsystems.hdwalletkit.ECDSASignature
import io.horizontalsystems.hdwalletkit.ECKey
import io.horizontalsystems.xrpkit.transaction.ISigner
import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.params.ECPrivateKeyParameters
import org.bouncycastle.crypto.signers.ECDSASigner
import org.bouncycastle.crypto.signers.HMacDSAKCalculator
import java.math.BigInteger

/** An [ISigner] whose answer the test decides: what an external device or a broken adapter could return. */
class StubSigner(
    override val publicKey: ByteArray,
    private val handler: suspend (ByteArray) -> ByteArray,
) : ISigner {
    override suspend fun sign(digest: ByteArray): ByteArray = handler(digest)
}

object SignatureFixtures {

    /** The same signature with `s` replaced by `n - s`: still valid ECDSA, no longer canonical. */
    fun highS(compact: ByteArray): ByteArray {
        val s = BigInteger(1, compact.copyOfRange(32, 64))
        return compact.copyOfRange(0, 32) + fixedLength(ECKey.ecParams.n.subtract(s))
    }

    /** The DER signature exactly as the kit produced it before signers were injected. */
    fun legacyDer(privateKey: BigInteger, digest: ByteArray): ByteArray {
        val (r, s) = legacyComponents(privateKey, digest)
        return ECDSASignature(r, s).encodeToDER()
    }

    /** A compact signature made outside the kit's `Signer`, as an external signer would make it. */
    fun compact(privateKey: BigInteger, digest: ByteArray): ByteArray {
        val (r, s) = legacyComponents(privateKey, digest)
        return fixedLength(r) + fixedLength(s)
    }

    private fun legacyComponents(privateKey: BigInteger, digest: ByteArray): Pair<BigInteger, BigInteger> {
        val signer = ECDSASigner(HMacDSAKCalculator(SHA256Digest()))
        signer.init(true, ECPrivateKeyParameters(privateKey, ECKey.ecParams))
        val components = signer.generateSignature(digest)
        var s = components[1]
        if (s > ECKey.HALF_CURVE_ORDER) {
            s = ECKey.ecParams.n.subtract(s)
        }
        return components[0] to s
    }

    private fun fixedLength(value: BigInteger): ByteArray {
        val bytes = value.toByteArray().dropWhile { it == 0.toByte() }.toByteArray()
        return ByteArray(32 - bytes.size) + bytes
    }
}
