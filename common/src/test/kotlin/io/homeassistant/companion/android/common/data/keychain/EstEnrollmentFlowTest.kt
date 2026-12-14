package io.homeassistant.companion.android.common.data.keychain

import com.sun.net.httpserver.HttpServer
import io.homeassistant.companion.android.common.data.TLSHelper
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.math.BigInteger
import java.net.InetAddress
import java.net.InetSocketAddress
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.PrivateKey
import java.security.PublicKey
import java.security.Signature
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.time.Instant
import java.time.ZoneOffset
import java.time.format.DateTimeFormatter
import java.util.Base64
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicReference
import javax.net.ssl.KeyManagerFactory
import javax.net.ssl.SSLContext
import javax.net.ssl.SSLHandshakeException
import javax.net.ssl.SSLServerSocket
import javax.net.ssl.SSLSocket
import javax.net.ssl.TrustManagerFactory
import javax.net.ssl.X509TrustManager
import kotlinx.coroutines.test.runTest
import okhttp3.OkHttpClient
import okhttp3.Request
import org.junit.jupiter.api.Assertions.assertArrayEquals
import org.junit.jupiter.api.Assertions.assertEquals
import org.junit.jupiter.api.Assertions.assertInstanceOf
import org.junit.jupiter.api.Assertions.assertThrows
import org.junit.jupiter.api.Assertions.assertTrue
import org.junit.jupiter.api.Test

class EstEnrollmentFlowTest {

    @Test
    fun `Generated PKCS#10 CSR has valid DER structure and verifies with public key`() {
        val keyPair = generateEcP256KeyPair()
        val csr = Pkcs10CsrGenerator.generate(keyPair, commonName = "pixel-9-pro")

        assertTrue(csr.pem.startsWith("-----BEGIN CERTIFICATE REQUEST-----\n"))
        assertTrue(csr.pem.endsWith("-----END CERTIFICATE REQUEST-----\n"))
        assertEquals(32, csr.publicKeyFingerprint.split(":").size)

        // Parse top-level CertificationRequest SEQUENCE { certReqInfo, sigAlgo, signature }
        val topSeq = readDerTlv(csr.der, 0)
        assertEquals(0x30, topSeq.tag)

        val certReqInfo = readDerTlv(topSeq.value, 0)
        assertEquals(0x30, certReqInfo.tag)
        val sigAlgo = readDerTlv(topSeq.value, certReqInfo.nextOffset)
        assertEquals(0x30, sigAlgo.tag)
        val sigBitString = readDerTlv(topSeq.value, sigAlgo.nextOffset)
        assertEquals(0x03, sigBitString.tag)
        assertEquals(0x00.toByte(), sigBitString.value[0]) // 0 unused bits

        val rawSig = sigBitString.value.copyOfRange(1, sigBitString.value.size)
        val certReqInfoDer = topSeq.value.copyOfRange(0, certReqInfo.nextOffset)

        val verified = Signature.getInstance("SHA256withECDSA").apply {
            initVerify(keyPair.public)
            update(certReqInfoDer)
        }.verify(rawSig)
        assertTrue(verified, "PKCS#10 CSR ECDSA signature must verify against public key")
    }

    @Test
    fun `EST simpleenroll handles 202 PendingApproval then 200 Enrolled and completes real mTLS handshake`() = runTest {
        // 1. Create a test CA and server cert
        val caKeyPair = generateEcP256KeyPair()
        val caCert = signX509Certificate(
            subjectCn = "Test Home Assistant CA",
            issuerCn = "Test Home Assistant CA",
            subjectPublicKey = caKeyPair.public,
            issuerPrivateKey = caKeyPair.private,
            serial = BigInteger.ONE,
            isCa = true,
        )
        val serverKeyPair = generateEcP256KeyPair()
        val serverCert = signX509Certificate(
            subjectCn = "localhost",
            issuerCn = "Test Home Assistant CA",
            subjectPublicKey = serverKeyPair.public,
            issuerPrivateKey = caKeyPair.private,
            serial = BigInteger.valueOf(2),
            isCa = false,
            sanIp = byteArrayOf(127, 0, 0, 1),
        )

        // 2. Client generates hardware-style ECDSA P-256 keypair + CSR
        val clientKeyPair = generateEcP256KeyPair()
        val csr = Pkcs10CsrGenerator.generate(clientKeyPair, commonName = "pixel-9-pro")

        // 3. Spin up mock EST server with manual-approval gate
        val approved = AtomicBoolean(false)
        val estServer = HttpServer.create(InetSocketAddress("127.0.0.1", 0), 0)
        estServer.createContext("/.well-known/est/simpleenroll") { exchange ->
            val requestBody = exchange.requestBody.readBytes().toString(Charsets.US_ASCII)
            val receivedDer = Base64.getMimeDecoder().decode(requestBody)
            assertArrayEquals(csr.der, receivedDer)

            if (!approved.get()) {
                exchange.responseHeaders.add("Retry-After", "5")
                exchange.sendResponseHeaders(202, -1)
            } else {
                val signedClientCert = signX509Certificate(
                    subjectCn = "pixel-9-pro",
                    issuerCn = "Test Home Assistant CA",
                    subjectPublicKey = clientKeyPair.public,
                    issuerPrivateKey = caKeyPair.private,
                    serial = BigInteger.valueOf(3),
                    isCa = false,
                )
                val pem = toPem(signedClientCert).toByteArray(Charsets.US_ASCII)
                exchange.responseHeaders.add("Content-Type", "application/x-pem-file")
                exchange.sendResponseHeaders(200, pem.size.toLong())
                exchange.responseBody.use { it.write(pem) }
            }
            exchange.close()
        }
        estServer.start()

        try {
            val estClient = EstEnrollmentClient(OkHttpClient())
            val enrollUrl = "http://127.0.0.1:${estServer.address.port}"

            // First call -> 202 PendingApproval
            val pending = estClient.simpleEnroll(enrollUrl, csr.der)
            assertEquals(EstEnrollResult.PendingApproval(5L), pending)

            // Admin approves CSR -> second call returns signed cert
            approved.set(true)
            val enrolled = estClient.simpleEnroll(enrollUrl, csr.der)
            val enrolledResult = assertInstanceOf(EstEnrollResult.Enrolled::class.java, enrolled)
            assertEquals(1, enrolledResult.chain.size)
            assertEquals("CN=pixel-9-pro", enrolledResult.chain[0].subjectX500Principal.name)
            assertArrayEquals(clientKeyPair.public.encoded, enrolledResult.chain[0].publicKey.encoded)

            // 4. Prove the enrolled cert completes a REAL mTLS handshake via TLSHelper + OkHttp
            val serverSslContext = buildServerSslContext(serverKeyPair.private, serverCert, caCert)
            val clientTrustManager = buildTrustManager(caCert)
            val receivedClientCn = AtomicReference<String?>(null)

            val serverSocket = (serverSslContext.serverSocketFactory.createServerSocket(
                0,
                5,
                InetAddress.getByName("127.0.0.1"),
            ) as SSLServerSocket).apply {
                needClientAuth = true
            }

            val acceptThread = Thread {
                repeat(2) {
                    try {
                        val socket = serverSocket.accept() as SSLSocket
                        socket.use { s ->
                            s.startHandshake()
                            val peerCert = s.session.peerCertificates.first() as X509Certificate
                            receivedClientCn.set(peerCert.subjectX500Principal.name)
                            val out = s.outputStream
                            out.write(
                                (
                                    "HTTP/1.1 200 OK\r\n" +
                                        "Content-Length: 2\r\n" +
                                        "Connection: close\r\n\r\nOK"
                                    ).toByteArray(Charsets.US_ASCII),
                            )
                            out.flush()
                        }
                    } catch (_: Exception) {
                        // First connection (without client cert) is expected to fail handshake
                    }
                }
            }.apply { start() }

            try {
                // 4a. Without client cert -> handshake rejected
                val noCertSsl = SSLContext.getInstance("TLS").apply {
                    init(null, arrayOf(clientTrustManager), null)
                }
                val unauthenticatedClient = OkHttpClient.Builder()
                    .sslSocketFactory(noCertSsl.socketFactory, clientTrustManager)
                    .build()
                assertThrows(SSLHandshakeException::class.java) {
                    unauthenticatedClient.newCall(
                        Request.Builder().url("https://127.0.0.1:${serverSocket.localPort}/").build(),
                    ).execute().close()
                }

                // 4b. With enrolled cert via Home Assistant's TLSHelper KeyManager -> 200 OK!
                val fakeKeyStore = InMemoryKeyStoreRepo(
                    ClientCertificate(clientKeyPair.private, enrolledResult.chain),
                )
                val tlsHelper = TLSHelper(ClientCertificateManager(EmptyKeyChainRepo(), fakeKeyStore))
                val keyManager = tlsHelper.getMTLSKeyManagerForOKHTTP()
                val mtlsSsl = SSLContext.getInstance("TLS").apply {
                    init(arrayOf(keyManager), arrayOf(clientTrustManager), null)
                }
                val mtlsClient = OkHttpClient.Builder()
                    .sslSocketFactory(mtlsSsl.socketFactory, clientTrustManager)
                    .build()

                mtlsClient.newCall(
                    Request.Builder().url("https://127.0.0.1:${serverSocket.localPort}/").build(),
                ).execute().use { response ->
                    assertEquals(200, response.code)
                    assertEquals("OK", response.body?.string())
                }
                assertEquals("CN=pixel-9-pro", receivedClientCn.get())
            } finally {
                serverSocket.close()
                acceptThread.join(3000)
            }
        } finally {
            estServer.stop(0)
        }
    }

    // --- Minimal test helpers (pure JDK, zero external deps) ---

    private fun generateEcP256KeyPair(): KeyPair =
        KeyPairGenerator.getInstance("EC").apply {
            initialize(ECGenParameterSpec("secp256r1"))
        }.generateKeyPair()

    private fun toPem(cert: X509Certificate): String {
        val b64 = Base64.getMimeEncoder(64, "\n".toByteArray(Charsets.US_ASCII)).encodeToString(cert.encoded)
        return "-----BEGIN CERTIFICATE-----\n$b64\n-----END CERTIFICATE-----\n"
    }

    private fun buildServerSslContext(
        serverKey: PrivateKey,
        serverCert: X509Certificate,
        caCert: X509Certificate,
    ): SSLContext {
        val ks = KeyStore.getInstance(KeyStore.getDefaultType()).apply {
            load(null, null)
            setKeyEntry("server", serverKey, charArrayOf(), arrayOf(serverCert, caCert))
        }
        val kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm()).apply {
            init(ks, charArrayOf())
        }
        val tm = buildTrustManager(caCert)
        return SSLContext.getInstance("TLS").apply {
            init(kmf.keyManagers, arrayOf(tm), null)
        }
    }

    private fun buildTrustManager(caCert: X509Certificate): X509TrustManager {
        val ts = KeyStore.getInstance(KeyStore.getDefaultType()).apply {
            load(null, null)
            setCertificateEntry("ca", caCert)
        }
        val tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm()).apply {
            init(ts)
        }
        return tmf.trustManagers.filterIsInstance<X509TrustManager>().first()
    }

    /** Minimal pure-Kotlin X.509 v3 ECDSA-SHA256 certificate signer for test CA / leaf certs. */
    private fun signX509Certificate(
        subjectCn: String,
        issuerCn: String,
        subjectPublicKey: PublicKey,
        issuerPrivateKey: PrivateKey,
        serial: BigInteger,
        isCa: Boolean,
        sanIp: ByteArray? = null,
    ): X509Certificate {
        val algoEcdsaSha256 = derSeq(
            byteArrayOf(0x06, 0x08, 0x2A, 0x86.toByte(), 0x48, 0xCE.toByte(), 0x3D, 0x04, 0x03, 0x02),
        )
        val version = derTlv(0xA0, derTlv(0x02, byteArrayOf(0x02))) // v3 (2)
        val serialDer = derTlv(0x02, serial.toByteArray())
        val issuer = derNameCn(issuerCn)
        val subject = derNameCn(subjectCn)

        val fmt = DateTimeFormatter.ofPattern("yyMMddHHmmss'Z'").withZone(ZoneOffset.UTC)
        val now = Instant.now()
        val notBefore = derTlv(0x17, fmt.format(now.minusSeconds(60)).toByteArray(Charsets.US_ASCII))
        val notAfter = derTlv(0x17, fmt.format(now.plusSeconds(86400)).toByteArray(Charsets.US_ASCII))
        val validity = derSeq(notBefore, notAfter)

        val extensions = mutableListOf<ByteArray>()
        if (isCa) {
            // basicConstraints (2.5.29.19) critical=true, cA=true
            val oidBc = byteArrayOf(0x06, 0x03, 0x55, 0x1D, 0x13)
            val bcVal = derSeq(derTlv(0x01, byteArrayOf(0xFF.toByte())))
            extensions += derSeq(oidBc, derTlv(0x01, byteArrayOf(0xFF.toByte())), derTlv(0x04, bcVal))
        }
        if (sanIp != null) {
            // subjectAltName (2.5.29.17) iPAddress [7]
            val oidSan = byteArrayOf(0x06, 0x03, 0x55, 0x1D, 0x11)
            val sanVal = derSeq(derTlv(0x87, sanIp))
            extensions += derSeq(oidSan, derTlv(0x04, sanVal))
        }

        val tbsParts = mutableListOf(version, serialDer, algoEcdsaSha256, issuer, validity, subject, subjectPublicKey.encoded)
        if (extensions.isNotEmpty()) {
            tbsParts += derTlv(0xA3, derSeq(*extensions.toTypedArray()))
        }
        val tbsCert = derSeq(*tbsParts.toTypedArray())

        val sig = Signature.getInstance("SHA256withECDSA").apply {
            initSign(issuerPrivateKey)
            update(tbsCert)
        }.sign()

        val certDer = derSeq(tbsCert, algoEcdsaSha256, derBitString(sig))
        return CertificateFactory.getInstance("X.509")
            .generateCertificate(ByteArrayInputStream(certDer)) as X509Certificate
    }

    private fun derNameCn(cn: String): ByteArray {
        val oidCn = byteArrayOf(0x06, 0x03, 0x55, 0x04, 0x03)
        return derSeq(derTlv(0x31, derSeq(oidCn, derTlv(0x0C, cn.toByteArray(Charsets.UTF_8)))))
    }

    private fun derSeq(vararg items: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        items.forEach { out.write(it) }
        return derTlv(0x30, out.toByteArray())
    }

    private fun derBitString(bytes: ByteArray): ByteArray =
        derTlv(0x03, byteArrayOf(0x00) + bytes)

    private fun derTlv(tag: Int, value: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(tag)
        when {
            value.size < 0x80 -> out.write(value.size)
            value.size <= 0xFF -> {
                out.write(0x81)
                out.write(value.size)
            }
            else -> {
                out.write(0x82)
                out.write((value.size shr 8) and 0xFF)
                out.write(value.size and 0xFF)
            }
        }
        out.write(value)
        return out.toByteArray()
    }

    private data class DerTlv(val tag: Int, val value: ByteArray, val nextOffset: Int)

    private fun readDerTlv(data: ByteArray, offset: Int): DerTlv {
        val tag = data[offset].toInt() and 0xFF
        val lenByte = data[offset + 1].toInt() and 0xFF
        val (length, valueStart) = if (lenByte < 0x80) {
            lenByte to (offset + 2)
        } else {
            val numBytes = lenByte and 0x7F
            var len = 0
            for (i in 0 until numBytes) {
                len = (len shl 8) or (data[offset + 2 + i].toInt() and 0xFF)
            }
            len to (offset + 2 + numBytes)
        }
        val value = data.copyOfRange(valueStart, valueStart + length)
        return DerTlv(tag, value, valueStart + length)
    }

    private class EmptyKeyChainRepo : KeyChainRepository {
        override suspend fun getClientCertProvider(): ClientCertProvider = object : ClientCertProvider {
            override val certificate: ClientCertificate? = null
        }

        override suspend fun select(alias: String): ClientCertificate? = null
        override suspend fun clear() = Unit
    }

    private class InMemoryKeyStoreRepo(
        private val cert: ClientCertificate,
    ) : KeyStoreRepository {
        override suspend fun getClientCertProvider(): ClientCertProvider = object : ClientCertProvider {
            override val certificate: ClientCertificate = cert
        }

        override suspend fun store(privateKey: PrivateKey, chain: Array<X509Certificate>) = cert
        override suspend fun generateHardwareKeyPair(): KeyPair = throw UnsupportedOperationException()
        override suspend fun storeCertificateChain(chain: Array<X509Certificate>) = cert
        override suspend fun savePendingEnrollment(pending: PendingEstEnrollment) = Unit
        override suspend fun getPendingEnrollment(): PendingEstEnrollment? = null
        override suspend fun clearPendingEnrollment() = Unit
        override suspend fun clear() = Unit
    }
}
