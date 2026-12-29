package io.horizontalsystems.xrpkit.transaction

import io.horizontalsystems.xrpkit.codec.BinarySerializer
import io.horizontalsystems.xrpkit.crypto.hexToBytes
import io.horizontalsystems.xrpkit.crypto.toHex
import io.horizontalsystems.xrpkit.models.Amount
import io.horizontalsystems.xrpkit.support.SignatureFixtures
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.math.BigInteger

class TransactionBuilderTest {

    private val privateKey = BigInteger(1, "D78B9735C3F26501C7337B8A5727FD53A6EFDBC6AA55984F098488561F985E23".hexToBytes())
    private val signer = Signer(privateKey)

    private val common = TransactionBuilder.Common(
        account = signer.accountId.address,
        sequence = 5,
        feeDrops = 12,
        lastLedgerSequence = 1020,
        signingPubKeyHex = signer.publicKey.toHex(),
    )

    private fun payment() = TransactionBuilder.payment(common, "rMxCKbEDwqr76QuheSUMdEGf4B9xJ8m5De", Amount.Xrp.fromDrops(1_000_000), destinationTag = null)

    @Test
    fun signingProducesDeterministicBlobAndHash() = runBlocking {
        val tx = payment()
        val signed = TransactionBuilder.sign(tx, signer, signer.publicKey)

        assertEquals(64, signed.hash.length)
        assertNotNull(tx["TxnSignature"])
        assertTrue(
            "DER signature is VL-encoded under TxnSignature",
            listOf("744630", "744730", "744830").any { signed.blobHex.contains(it) },
        )

        val signedAgain = TransactionBuilder.sign(payment(), signer, signer.publicKey)
        assertEquals(signed.hash, signedAgain.hash)

        // the signing hash excludes the signature; the transaction hash covers the whole blob
        assertEquals(signed.hash, BinarySerializer.transactionHash(signed.blob).toHex())
    }

    @Test
    fun signedBlobIsTheOneTheKitBuiltBeforeSignersWereInjected() = runBlocking {
        val legacy = payment()
        legacy["TxnSignature"] = SignatureFixtures.legacyDer(privateKey, BinarySerializer.signingHash(legacy)).toHex()

        val signed = TransactionBuilder.sign(payment(), signer, signer.publicKey)

        assertEquals(BinarySerializer.serialize(legacy).toHex(), signed.blobHex)
    }
}
