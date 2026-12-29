@file:Suppress("DEPRECATION", "unused")

package io.horizontalsystems.xrpkit.support

import io.horizontalsystems.xrpkit.XrpKit
import io.horizontalsystems.xrpkit.transaction.ISigner
import io.horizontalsystems.xrpkit.transaction.Signer
import java.math.BigDecimal

/**
 * Never run, only compiled: the calls a wallet made before signers were injected must keep
 * compiling next to the ones that take an [ISigner], without an ambiguous overload.
 */
private suspend fun callsThatMustKeepCompiling(kit: XrpKit, signer: ISigner, seed: ByteArray) {
    val amount = BigDecimal.ONE
    val tag: Long? = null
    val memo: String? = null

    kit.sendXrp("r", amount, tag, memo)
    kit.sendXrp("r", amount)
    kit.sendToken("USD", "r", "r", amount, tag, memo)
    kit.setTrustLine("USD", "r")
    Signer.getInstance(seed)

    kit.sendXrp("r", amount, tag, memo, signer)
    kit.sendXrp("r", amount, signer = signer)
    kit.sendToken("USD", "r", "r", amount, tag, memo, signer)
    kit.sendToken("USD", "r", "r", amount, signer = signer)
    kit.setTrustLine("USD", "r", signer = signer)
    kit.setTrustLine("USD", "r", signer = Signer(Signer.privateKey(seed)))
}
