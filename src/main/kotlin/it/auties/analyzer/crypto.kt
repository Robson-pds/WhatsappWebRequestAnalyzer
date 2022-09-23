package it.auties.analyzer

import it.auties.bytes.Bytes.ofBase64
import it.auties.whatsapp.binary.Decoder
import it.auties.whatsapp.binary.MessageWrapper
import it.auties.whatsapp.crypto.AesGmc
import org.openqa.selenium.devtools.v102.network.model.WebSocketFrameReceived
import org.openqa.selenium.devtools.v102.network.model.WebSocketFrameSent

private val decoder = Decoder()

fun handleReceivedMessage(msg: WebSocketFrameReceived) {
    val payload = msg.response.payloadData
    if (msg.response.opcode.toInt() != 2) {
        return
    }

    handleBinaryMessage(payload, false)
}

fun handleSentMessage(msg: WebSocketFrameSent) {
    val payload = msg.response.payloadData
    if (msg.response.opcode?.toInt() != 2) {
        return
    }

    handleBinaryMessage(payload, true)
}

private fun handleBinaryMessage(payload: String, request: Boolean) {
    val message = runCatching {
        MessageWrapper(ofBase64(payload))
    }.getOrNull() ?: return

    val counter = if(request) whatsappKeys.writeIv.getAndIncrement() else whatsappKeys.readIv.getAndIncrement()
    val node = ArrayList(whatsappKeys.keys).firstNotNullOfOrNull { key ->
        message.decoded().firstNotNullOfOrNull { decoded ->
            runCatching {
                val plainText = AesGmc.cipher(counter, decoded.toByteArray(), key.toByteArray(), false);
                val node = decoder.decode(plainText)
                if(request) {
                    onMessageSent(node)
                }else {
                    onMessageReceived(node)
                }

                node
            }.getOrNull()
        }
    }

    if (node != null) {
        return
    }

    println("Cannot decode node")
}