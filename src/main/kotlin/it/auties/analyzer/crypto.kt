package it.auties.analyzer

import it.auties.bytes.Bytes
import it.auties.bytes.Bytes.ofBase64
import it.auties.whatsapp.binary.Decoder
import it.auties.whatsapp.binary.MessageWrapper
import it.auties.whatsapp.crypto.AesGmc
import it.auties.whatsapp.model.request.Node
import org.openqa.selenium.devtools.v111.network.model.WebSocketFrameReceived
import org.openqa.selenium.devtools.v111.network.model.WebSocketFrameSent
import kotlin.math.max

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
    val node = whatsappKeys.keys.copy()
        .firstNotNullOfOrNull { decodeNodeOrFallback(message, counter, it, request) }
    if (node != null) {
        return
    }

    println("Cannot decode node")
}

private fun decodeNodeOrFallback(
    message: MessageWrapper,
    counter: Long,
    key: Bytes,
    request: Boolean
): Node? {
    val result = tryDecodeNode(message, counter, key, request)
    if (result != null) {
        return result
    }

    // Try to rescue the message, there is obviously a better way, but it works and performs well enough
    val lowerBound = max(counter - 10, 0)
    val upperBound = counter + 10
    return (lowerBound..upperBound)
        .firstNotNullOfOrNull { tryDecodeNode(message, it, key, request) }
}

private fun tryDecodeNode(message: MessageWrapper, counter: Long, key: Bytes, request: Boolean): Node? =
    message.decoded().firstNotNullOfOrNull { decoded -> decodeNode(counter, decoded, key, request) }

private fun decodeNode(counter: Long, decoded: Bytes, key: Bytes, request: Boolean) = runCatching {
    val plainText = AesGmc.decrypt(counter, decoded.toByteArray(), key.toByteArray())
    val decoder = Decoder(singleByteTokens, doubleByteTokens)
    val node = decoder.readNode(plainText)
    if (request) {
        onMessageSent(node)
    } else {
        onMessageReceived(node)
    }

    node
}.getOrNull()