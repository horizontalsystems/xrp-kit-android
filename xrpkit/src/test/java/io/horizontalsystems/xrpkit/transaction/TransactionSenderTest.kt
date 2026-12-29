package io.horizontalsystems.xrpkit.transaction

import com.google.gson.JsonObject
import com.google.gson.JsonParser
import io.horizontalsystems.hdwalletkit.ECKey
import io.horizontalsystems.xrpkit.XrpKit
import io.horizontalsystems.xrpkit.codec.BinarySerializer
import io.horizontalsystems.xrpkit.crypto.Hashes
import io.horizontalsystems.xrpkit.crypto.hexToBytes
import io.horizontalsystems.xrpkit.crypto.toHex
import io.horizontalsystems.xrpkit.database.Storage
import io.horizontalsystems.xrpkit.models.Amount
import io.horizontalsystems.xrpkit.models.Transaction
import io.horizontalsystems.xrpkit.network.RpcProvider
import io.horizontalsystems.xrpkit.support.SignatureFixtures
import io.horizontalsystems.xrpkit.support.StubSigner
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineStart
import kotlinx.coroutines.async
import kotlinx.coroutines.cancel
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.job
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.supervisorScope
import okhttp3.Interceptor
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Protocol
import okhttp3.Response
import okhttp3.ResponseBody.Companion.toResponseBody
import okio.Buffer
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import org.mockito.Mockito
import java.math.BigInteger
import java.net.URL

class TransactionSenderTest {

    private val privateKey = BigInteger(1, "D78B9735C3F26501C7337B8A5727FD53A6EFDBC6AA55984F098488561F985E23".hexToBytes())
    private val otherPrivateKey = BigInteger(1, ByteArray(32) { 0x07 })
    private val signer = Signer(privateKey)
    private val address = signer.accountId.address
    private val destination = "rMxCKbEDwqr76QuheSUMdEGf4B9xJ8m5De"

    private val transport = Transport().apply {
        answer("account_info", """{"account_data":{"Account":"$address","Balance":"100000000","Sequence":5,"OwnerCount":0,"Flags":0}}""")
        answer("fee", """{"drops":{"base_fee":"10","open_ledger_fee":"12","minimum_fee":"10","median_fee":"5000"}}""")
        answer("server_state", """{"state":{"validated_ledger":{"seq":1000,"reserve_base":1000000,"reserve_inc":200000}}}""")
        answer("submit", """{"engine_result":"tesSUCCESS","engine_result_code":0,"accepted":true,"applied":true}""")
    }
    private val storage: Storage = Mockito.mock(Storage::class.java)
    private val sender = TransactionSender(
        address,
        RpcProvider.create(listOf(URL("http://xrpl.invalid/")), OkHttpClient.Builder().addInterceptor(transport).build()),
        storage,
    )

    /** Answers JSON-RPC calls by method name and records them; nothing reaches the network. */
    private class Transport : Interceptor {
        private val answers = mutableMapOf<String, String>()
        val calls = mutableListOf<Pair<String, JsonObject>>()

        fun answer(method: String, result: String) {
            answers[method] = result
        }

        fun calls(method: String) = calls.filter { it.first == method }.map { it.second }

        override fun intercept(chain: Interceptor.Chain): Response {
            val buffer = Buffer().also { chain.request().body!!.writeTo(it) }
            val request = JsonParser.parseString(buffer.readUtf8()).asJsonObject
            val method = request.get("method").asString
            synchronized(calls) { calls.add(method to request.getAsJsonArray("params")[0].asJsonObject) }

            return Response.Builder()
                .request(chain.request())
                .protocol(Protocol.HTTP_1_1)
                .code(200)
                .message("OK")
                .body("""{"result":${answers.getValue(method)}}""".toResponseBody("application/json".toMediaType()))
                .build()
        }
    }

    private fun submitBlobs(): List<String> = transport.calls("submit").map { it.get("tx_blob").asString }

    private fun saved(): List<Transaction> = Mockito.mockingDetails(storage).invocations
        .filter { it.method.name == "saveTransaction" }
        .map { it.arguments[0] as Transaction }

    private fun external(key: BigInteger = privateKey, publicKey: ByteArray = signer.publicKey) =
        StubSigner(publicKey) { digest -> SignatureFixtures.compact(key, digest) }

    private fun common(memo: String? = "hi") = TransactionBuilder.Common(
        account = address,
        sequence = 5,
        feeDrops = 12,
        lastLedgerSequence = 1000 + TransactionSender.LAST_LEDGER_OFFSET,
        signingPubKeyHex = signer.publicKey.toHex(),
        memo = memo,
    )

    /** The blob as the kit built it before signers were injected: DER straight from the ECDSA components. */
    private fun legacyBlob(): String {
        val tx = TransactionBuilder.payment(common(), destination, Amount.Xrp.fromDrops(1_000_000), 42)
        tx["TxnSignature"] = SignatureFixtures.legacyDer(privateKey, BinarySerializer.signingHash(tx)).toHex()
        return BinarySerializer.serialize(tx).toHex()
    }

    private suspend fun send(signer: ISigner = this.signer): Transaction =
        sender.sendPayment(signer, destination, Amount.Xrp.fromDrops(1_000_000), 42, "hi")

    private fun assertNothingLeftTheDevice() {
        assertTrue("nothing is submitted", transport.calls("submit").isEmpty())
        Mockito.verifyNoInteractions(storage)
    }

    private inline fun <reified E : Throwable> assertThrows(noinline block: suspend () -> Unit): E {
        try {
            runBlocking { block() }
        } catch (e: Throwable) {
            if (e is E) return e
            throw AssertionError("expected ${E::class.java.simpleName}, got $e", e)
        }
        throw AssertionError("expected ${E::class.java.simpleName}")
    }

    @Test
    fun builtInSignerStillProducesTheBytesItAlwaysDid() = runBlocking {
        val transaction = send()

        assertEquals(listOf(legacyBlob()), submitBlobs())
        assertEquals(BinarySerializer.transactionHash(legacyBlob().hexToBytes()).toHex(), transaction.hash)
        assertEquals(listOf(transaction.hash), saved().map { it.hash })
    }

    @Test
    fun externalSignerProducesTheSameBlobAsThePrivateKeyPath() = runBlocking {
        val fromSigner = send()
        val fromExternal = send(external())

        val blobs = submitBlobs()
        assertEquals(2, blobs.size)
        assertEquals("the built-in signer still produces the bytes it always did", legacyBlob(), blobs[0])
        assertEquals(blobs[0], blobs[1])
        assertEquals(fromSigner.hash, fromExternal.hash)
        assertEquals(2, saved().size)
    }

    @Test
    fun tokenPaymentGoesThroughTheExternalSigner() = runBlocking {
        val issued = Amount.Issued("1.5".toBigDecimal(), "USD", destination)

        val fromSigner = sender.sendPayment(signer, destination, issued, null, null, sendMax = issued)
        val fromExternal = sender.sendPayment(external(), destination, issued, null, null, sendMax = issued)

        val blobs = submitBlobs()
        assertEquals(2, blobs.size)
        assertEquals(blobs[0], blobs[1])
        assertEquals(fromSigner.hash, fromExternal.hash)
    }

    @Test
    fun trustLineGoesThroughTheExternalSigner() = runBlocking {
        val fromSigner = sender.setTrustLine(signer, "USD", destination, XrpKit.DEFAULT_TRUST_LIMIT, null)
        val fromExternal = sender.setTrustLine(external(), "USD", destination, XrpKit.DEFAULT_TRUST_LIMIT, null)

        val blobs = submitBlobs()
        assertEquals(2, blobs.size)
        assertEquals(blobs[0], blobs[1])
        assertEquals(fromSigner.hash, fromExternal.hash)
        assertEquals("TrustSet", fromExternal.type)

        // against the bytes the kit built before signers were injected
        val tx = TransactionBuilder.trustSet(common(memo = null), "USD", destination, XrpKit.DEFAULT_TRUST_LIMIT)
        tx["TxnSignature"] = SignatureFixtures.legacyDer(privateKey, BinarySerializer.signingHash(tx)).toHex()
        assertEquals(BinarySerializer.serialize(tx).toHex(), blobs[0])
    }

    @Test
    fun signerReceivesTheSigningHashOfTheSubmittedTransaction() = runBlocking {
        val digests = mutableListOf<ByteArray>()
        val external = StubSigner(signer.publicKey) { digest ->
            digests.add(digest.copyOf())
            SignatureFixtures.compact(privateKey, digest)
        }

        send(external)

        // SHA-512Half of the signing prefix and the transaction without its signature
        val tx = TransactionBuilder.payment(common(), destination, Amount.Xrp.fromDrops(1_000_000), 42)
        val expected = Hashes.sha512Half(byteArrayOf(0x53, 0x54, 0x58, 0x00), BinarySerializer.serialize(tx, forSigning = true))

        assertEquals(1, digests.size)
        assertArrayEquals(expected, digests[0])
        assertEquals(32, expected.size)
    }

    @Test
    fun signerCannotChangeWhatIsVerifiedOrSubmitted() = runBlocking {
        // a signer that scribbles over the digest it was given and over the signature it returned
        var returned: ByteArray? = null
        val publicKey = signer.publicKey.copyOf()
        val external = object : ISigner {
            override val publicKey: ByteArray get() = publicKey
            override suspend fun sign(digest: ByteArray): ByteArray {
                val signature = SignatureFixtures.compact(privateKey, digest)
                digest.fill(0)
                returned = signature
                return signature
            }
        }

        send(external)
        returned!!.fill(0)

        assertEquals(listOf(legacyBlob()), submitBlobs())
    }

    @Test
    fun signatureOfAnotherKeyIsRefused() {
        assertThrows<XrpKit.SignError.InvalidSignature> { send(external(key = otherPrivateKey)) }
        assertNothingLeftTheDevice()
    }

    @Test
    fun signatureOverOtherBytesIsRefused() {
        val external = StubSigner(signer.publicKey) {
            SignatureFixtures.compact(privateKey, Hashes.sha512Half("something else".toByteArray()))
        }

        assertThrows<XrpKit.SignError.InvalidSignature> { send(external) }
        assertNothingLeftTheDevice()
    }

    @Test
    fun nonCanonicalSignatureIsRefused() {
        val external = StubSigner(signer.publicKey) { digest ->
            SignatureFixtures.highS(SignatureFixtures.compact(privateKey, digest))
        }

        assertThrows<XrpKit.SignError.InvalidSignature> { send(external) }
        assertNothingLeftTheDevice()
    }

    @Test
    fun signatureOfWrongLengthIsRefused() {
        val der = StubSigner(signer.publicKey) { digest -> SignatureFixtures.legacyDer(privateKey, digest) }
        val recoverable = StubSigner(signer.publicKey) { digest -> SignatureFixtures.compact(privateKey, digest) + byteArrayOf(0) }
        val empty = StubSigner(signer.publicKey) { ByteArray(0) }

        assertThrows<XrpKit.SignError.InvalidSignatureLength> { send(der) }
        assertThrows<XrpKit.SignError.InvalidSignatureLength> { send(recoverable) }
        assertThrows<XrpKit.SignError.InvalidSignatureLength> { send(empty) }
        assertNothingLeftTheDevice()
    }

    @Test
    fun signerErrorIsRethrownUnchanged() {
        class DeviceError(val code: Int) : Exception()

        val deviceError = DeviceError(7)
        val cancellation = CancellationException("user dismissed the prompt")
        val failing = StubSigner(signer.publicKey) { throw deviceError }
        val cancelled = StubSigner(signer.publicKey) { throw cancellation }

        assertSame(deviceError, assertThrows<DeviceError> { send(failing) })
        assertSame(cancellation, assertThrows<CancellationException> { send(cancelled) })

        assertNothingLeftTheDevice()
    }

    @Test
    fun sendCancelledWhileSigningIsNotSubmitted() = runBlocking {
        // the signer answers with a good signature, but the send was cancelled while it worked
        val external = StubSigner(signer.publicKey) { digest ->
            currentCoroutineContext().job.cancel()
            SignatureFixtures.compact(privateKey, digest)
        }

        supervisorScope {
            val result = async(start = CoroutineStart.UNDISPATCHED) { send(external) }
            try {
                result.await()
                fail("expected a cancellation")
            } catch (e: CancellationException) {
                // expected
            }
        }

        assertNothingLeftTheDevice()
    }

    @Test
    fun signerOfAnotherAddressIsNotAskedToSign() {
        var asked = 0
        val other = StubSigner(ECKey(otherPrivateKey, true).pubKey) { digest ->
            asked++
            SignatureFixtures.compact(otherPrivateKey, digest)
        }
        val malformed = StubSigner(signer.publicKey.copyOf(32)) {
            asked++
            ByteArray(64)
        }
        val uncompressed = StubSigner(ECKey(privateKey, false).pubKey) { digest ->
            asked++
            SignatureFixtures.compact(privateKey, digest)
        }

        assertThrows<TransactionSender.SendError.SignerMismatch> { send(other) }
        assertThrows<TransactionSender.SendError.SignerMismatch> { send(malformed) }
        assertThrows<TransactionSender.SendError.SignerMismatch> { send(uncompressed) }

        assertEquals(0, asked)
        assertTrue("nothing is fetched for a signer that cannot sign for this account", transport.calls.isEmpty())
        assertNothingLeftTheDevice()
    }

    @Test
    fun rejectedTransactionIsNotStored() {
        transport.answer("submit", """{"engine_result":"tefPAST_SEQ","engine_result_code":-190,"engine_result_message":"This sequence number has already passed."}""")

        assertThrows<TransactionSender.SendError.Rejected> { send(external()) }
        Mockito.verifyNoInteractions(storage)
    }
}
