package io.github.xiangwang2000.dnsshield.service

import io.github.xiangwang2000.dnsshield.BuildConfig
import io.github.xiangwang2000.dnsshield.logError
import java.io.FileOutputStream
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.withTimeout

internal fun dnsUdpPayloadForClient(
    responseData: ByteArray,
    query: ParsedDnsQuery,
    ipHeaderBytes: Int
): ByteArray {
    val maximumBytes = DnsMessageValidator.maxClientUdpResponseBytes(
        query, ipHeaderBytes = ipHeaderBytes
    )
    if (responseData.size <= maximumBytes) return responseData
    return DnsMessageValidator.truncateResponseForClient(responseData, query, maximumBytes)
        ?: DnsMessageValidator.buildServFailResponse(query)
}

/** Translate client packets into DNS queries. The service owns admission and response commitment. */
internal class VpnDnsPacketHandler(private val queries: QueryHandler) {
    fun interface QueryHandler {
        fun submit(packet: DnsClientQuery, receivedAtNanos: Long, writer: DnsResponseWriter)
    }

    fun handlePacket(packet: ByteArray, length: Int, outputStream: FileOutputStream) {
        val receivedAtNanos = System.nanoTime()
        if (length in 1..packet.size && (packet[0].toInt() ushr 4 and 15) == 6) {
            handleIpv6Packet(packet, length, receivedAtNanos, outputStream)
            return
        }
        when (val parsed = DnsIpv4UdpQueryParser.parse(packet, length)) {
            is Ipv4UdpDnsParseResult.Query -> {
                val dnsPacket = parsed.packet
                queries.submit(dnsPacket, receivedAtNanos, DnsResponseWriter { response ->
                    sendResponsePacket(response, dnsPacket.sourceIp, dnsPacket.destinationIp,
                        dnsPacket.sourcePort, outputStream, query = dnsPacket.query)
                })
            }
            Ipv4UdpDnsParseResult.NotDns -> return
            is Ipv4UdpDnsParseResult.Rejected -> {
                if (BuildConfig.VPN_TUNNEL_DEVICE_TEST) {
                    DnsVpnService.testHooks.recordVpnTunnelPacketRejection(parsed.reason)
                }
                val request = DnsLogRuntime.beginDnsRequest(receivedAtNanos)
                try {
                    parsed.dnsErrorResponse?.let { response ->
                        sendResponsePacket(
                            responseData = response.dnsPayload,
                            clientIp = response.clientIp,
                            mockDnsIp = response.resolverIp,
                            clientPort = response.clientPort,
                            outputStream = outputStream
                        )
                    }
                } finally {
                    DnsLogRuntime.completeDnsRequest(request, DnsClientTerminalOutcome.REJECTED)
                }
            }
        }
    }

    private fun handleIpv6Packet(
        packet: ByteArray,
        length: Int,
        receivedAtNanos: Long,
        outputStream: FileOutputStream
    ) {
        when (val parsed = DnsIpv6UdpQueryParser.parse(packet, length)) {
            is Ipv6UdpDnsParseResult.Query -> {
                val dnsPacket = parsed.packet
                queries.submit(dnsPacket, receivedAtNanos, DnsResponseWriter { response ->
                    sendResponsePacket(response, dnsPacket.sourceIp, dnsPacket.destinationIp,
                        dnsPacket.sourcePort, outputStream, query = dnsPacket.query)
                })
            }
            Ipv6UdpDnsParseResult.NotDns -> return
            is Ipv6UdpDnsParseResult.Rejected -> {
                val request = DnsLogRuntime.beginDnsRequest(receivedAtNanos)
                try {
                    parsed.dnsErrorResponse?.let { response ->
                        sendResponsePacket(response.dnsPayload, response.clientIp,
                            response.resolverIp, response.clientPort, outputStream)
                    }
                } finally {
                    DnsLogRuntime.completeDnsRequest(request, DnsClientTerminalOutcome.REJECTED)
                }
            }
        }
    }

    suspend fun handleTcpQuery(payload: ByteArray, send: (ByteArray) -> Unit) {
        val receivedAtNanos = System.nanoTime()
        val parsed = DnsMessageValidator.parseQuery(payload, DnsTcpFrameCodec.MAX_DNS_MESSAGE_BYTES)
        if (parsed is DnsQueryParseResult.Rejected) {
            val request = DnsLogRuntime.beginDnsRequest(receivedAtNanos)
            try {
                DnsMessageValidator.buildParseErrorResponse(
                    payload, parsed.reason, DnsTcpFrameCodec.MAX_DNS_MESSAGE_BYTES
                )?.let(send)
            } finally {
                DnsLogRuntime.completeDnsRequest(request, DnsClientTerminalOutcome.REJECTED)
            }
            return
        }
        val query = (parsed as DnsQueryParseResult.Valid).query
        val result = CompletableDeferred<ByteArray>()
        val packet = ParsedTcpDnsQuery(payload, query)
        queries.submit(packet, receivedAtNanos, DnsResponseWriter {
            // The response is already committed. Stream I/O stays outside the state lock.
            result.complete(it)
        })
        val response = withTimeout(6_100L) { result.await() }
        send(response)
    }

    private fun sendResponsePacket(
        responseData: ByteArray,
        clientIp: ByteArray,
        mockDnsIp: ByteArray,
        clientPort: Int,
        outputStream: FileOutputStream,
        query: ParsedDnsQuery? = null
    ) {
        val clientResponse = query?.let { dnsQuery ->
            dnsUdpPayloadForClient(
                responseData = responseData,
                query = dnsQuery,
                ipHeaderBytes = if (clientIp.size == 16) 40 else 20
            )
        } ?: responseData
        val responseIpPacket = if (clientIp.size == 16) {
            DnsIpv6ResponsePacketBuilder.build(
                srcIp = mockDnsIp, dstIp = clientIp, srcPort = 53, dstPort = clientPort,
                payload = clientResponse
            )
        } else {
            DnsResponsePacketBuilder.build(
                srcIp = mockDnsIp, dstIp = clientIp, srcPort = 53, dstPort = clientPort,
                payload = clientResponse
            )
        }

        try {
            synchronized(outputStream) {
                outputStream.write(responseIpPacket)
                outputStream.flush()
            }
        } catch (e: Exception) {
            logError(DnsVpnService.TAG, "Error writing packet to TUN output stream", e)
        }
    }
}
