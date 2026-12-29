package io.horizontalsystems.xrpkit.transaction

import io.horizontalsystems.hdwalletkit.ECKey
import io.horizontalsystems.hdwalletkit.HDWallet
import io.horizontalsystems.xrpkit.crypto.AccountId
import org.bouncycastle.crypto.digests.SHA256Digest
import org.bouncycastle.crypto.params.ECPrivateKeyParameters
import org.bouncycastle.crypto.signers.ECDSASigner
import org.bouncycastle.crypto.signers.HMacDSAKCalculator
import java.math.BigInteger

/**
 * secp256k1 signer for XRPL transactions that holds the private key in memory.
 *
 * Keys follow the BIP44 path used by Ledger, Trust Wallet, Exodus and Xaman for mnemonic accounts:
 * m/44'/144'/0'/0/0, with the BIP32 leaf private key used directly as the XRPL signing key.
 *
 * Prefer an own [ISigner] that keeps the key out of the process memory between signatures.
 */
class Signer(private val privateKey: BigInteger) : ISigner {

    /** 33-byte compressed public key, the value of the SigningPubKey transaction field. */
    override val publicKey: ByteArray = ECKey(privateKey, true).pubKey

    val accountId: AccountId = AccountId.fromPublicKey(publicKey)

    /**
     * Signs a 32-byte digest (SHA-512Half of the signing prefix and serialized transaction) with
     * deterministic RFC 6979 nonces and a canonical low-S value, as XRPL requires, and returns
     * the 64-byte compact `r | s` signature.
     */
    override suspend fun sign(digest: ByteArray): ByteArray {
        require(digest.size == 32) { "Invalid digest size: ${digest.size}" }

        val signer = ECDSASigner(HMacDSAKCalculator(SHA256Digest()))
        signer.init(true, ECPrivateKeyParameters(privateKey, ECKey.ecParams))
        val components = signer.generateSignature(digest)
        var s = components[1]
        if (s > ECKey.HALF_CURVE_ORDER) {
            s = ECKey.ecParams.n.subtract(s)
        }
        return fixedLength(components[0]) + fixedLength(s)
    }

    /** 32 bytes, big-endian: `toByteArray` adds a sign byte or drops leading zeros. */
    private fun fixedLength(value: BigInteger): ByteArray {
        val bytes = value.toByteArray()
        return when {
            bytes.size == 32 -> bytes
            bytes.size > 32 -> bytes.copyOfRange(bytes.size - 32, bytes.size)
            else -> ByteArray(32 - bytes.size) + bytes
        }
    }

    companion object {
        const val COIN_TYPE = 144

        @Deprecated("Implement ISigner and pass it to the kit, so that the seed never reaches the kit")
        fun getInstance(seed: ByteArray, account: Int = 0): Signer = Signer(privateKey(seed, account))

        /**
         * Classic address of a 33-byte compressed secp256k1 public key. Bytes that are not such a
         * key have no address: nobody could spend from it.
         */
        fun address(publicKey: ByteArray): String {
            require(isPublicKey(publicKey)) { "Not a compressed secp256k1 public key" }

            return AccountId.fromPublicKey(publicKey).address
        }

        private fun isPublicKey(publicKey: ByteArray): Boolean {
            if (publicKey.size != 33 || (publicKey[0] != 0x02.toByte() && publicKey[0] != 0x03.toByte())) return false

            return try {
                ECKey.ecParams.curve.decodePoint(publicKey).isValid
            } catch (e: RuntimeException) {
                // not a point on the curve
                false
            }
        }

        fun privateKey(seed: ByteArray, account: Int = 0): BigInteger {
            val hdWallet = HDWallet(seed, COIN_TYPE, HDWallet.Purpose.BIP44)
            return hdWallet.privateKey(account, 0, true).privKey
        }

        fun accountId(seed: ByteArray, account: Int = 0): AccountId {
            val publicKey = ECKey(privateKey(seed, account), true).pubKey
            return AccountId.fromPublicKey(publicKey)
        }
    }
}
