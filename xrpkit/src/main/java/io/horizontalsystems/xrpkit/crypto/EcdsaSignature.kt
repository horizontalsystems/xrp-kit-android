package io.horizontalsystems.xrpkit.crypto

import io.horizontalsystems.hdwalletkit.ECKey
import io.horizontalsystems.xrpkit.XrpKit
import org.bouncycastle.crypto.params.ECPublicKeyParameters
import org.bouncycastle.crypto.signers.ECDSASigner
import java.math.BigInteger

/** Checks and encodes the compact secp256k1 signature an `ISigner` returns. */
internal object EcdsaSignature {
    const val COMPACT_LENGTH = 64

    /** Throws unless [compact] is a 64-byte low-S signature of [digest] made by the key of [publicKey]. */
    fun validate(compact: ByteArray, digest: ByteArray, publicKey: ByteArray) {
        if (compact.size != COMPACT_LENGTH) {
            throw XrpKit.SignError.InvalidSignatureLength()
        }

        val r = BigInteger(1, compact.copyOfRange(0, 32))
        val s = BigInteger(1, compact.copyOfRange(32, 64))

        // HALF_CURVE_ORDER is the largest s of a fully canonical signature
        if (s.signum() == 0 || s > ECKey.HALF_CURVE_ORDER) {
            throw XrpKit.SignError.InvalidSignature()
        }

        if (digest.size != 32 || !isValid(r, s, digest, publicKey)) {
            throw XrpKit.SignError.InvalidSignature()
        }
    }

    private fun isValid(r: BigInteger, s: BigInteger, digest: ByteArray, publicKey: ByteArray): Boolean {
        if (publicKey.size != 33 || (publicKey[0] != 0x02.toByte() && publicKey[0] != 0x03.toByte())) return false

        val point = try {
            ECKey.ecParams.curve.decodePoint(publicKey)
        } catch (e: RuntimeException) {
            // not a point on the curve
            return false
        }

        val verifier = ECDSASigner()
        verifier.init(false, ECPublicKeyParameters(point, ECKey.ecParams))
        // false for r or s outside [1, n - 1]
        return verifier.verifySignature(digest, r, s)
    }

    /**
     * Strict DER: `30 len 02 len r 02 len s`, each integer without redundant leading zeros and
     * with one zero byte in front when its top bit is set.
     */
    fun der(compact: ByteArray): ByteArray {
        require(compact.size == COMPACT_LENGTH) { "Invalid compact signature size: ${compact.size}" }
        val r = derInteger(compact.copyOfRange(0, 32))
        val s = derInteger(compact.copyOfRange(32, 64))

        return byteArrayOf(0x30, (r.size + s.size).toByte()) + r + s
    }

    private fun derInteger(bytes: ByteArray): ByteArray {
        var value = bytes.dropWhile { it == 0.toByte() }.toByteArray()

        if (value.isEmpty()) {
            value = byteArrayOf(0)
        } else if (value[0].toInt() and 0x80 != 0) {
            value = byteArrayOf(0) + value
        }

        return byteArrayOf(0x02, value.size.toByte()) + value
    }
}
