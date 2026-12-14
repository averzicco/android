package io.homeassistant.companion.android.common.data.keychain

import java.io.ByteArrayInputStream
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.util.Base64
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody

sealed interface EstEnrollResult {
    data class Enrolled(val chain: Array<X509Certificate>) : EstEnrollResult {
        override fun equals(other: Any?): Boolean =
            this === other || (other is Enrolled && chain.contentEquals(other.chain))

        override fun hashCode(): Int = chain.contentHashCode()
    }

    /** Server accepted the CSR and is waiting for manual administrator approval (RFC 7030 §4.2.3). */
    data class PendingApproval(val retryAfterSeconds: Long?) : EstEnrollResult

    data class Error(val httpCode: Int, val message: String) : EstEnrollResult
}

/**
 * Minimal EST (Enrollment over Secure Transport, RFC 7030) client for `simpleenroll`.
 *
 * Accepts both standard RFC 7030 `application/pkcs7-mime` (base64 PKCS#7 certs-only) responses
 * and plain PEM (`-----BEGIN CERTIFICATE-----`) responses for easy compatibility with lightweight
 * enrollment endpoints (e.g., Cloudflare Workers).
 */
class EstEnrollmentClient(
    private val okHttpClient: OkHttpClient,
) {
    private companion object {
        private const val SIMPLE_ENROLL_PATH = "/.well-known/est/simpleenroll"
        private val PKCS10_MEDIA_TYPE = "application/pkcs10".toMediaType()
    }

    suspend fun simpleEnroll(
        enrollmentUrl: String,
        csrDer: ByteArray,
        bearerToken: String? = null,
    ): EstEnrollResult = withContext(Dispatchers.IO) {
        val url = resolveEnrollUrl(enrollmentUrl)
        val encodedCsr = Base64.getMimeEncoder(64, "\n".toByteArray(Charsets.US_ASCII))
            .encodeToString(csrDer)

        val requestBuilder = Request.Builder()
            .url(url)
            .header("Content-Transfer-Encoding", "base64")
            .header("Accept", "application/pkcs7-mime, application/x-pem-file, text/plain")
            .post(encodedCsr.toRequestBody(PKCS10_MEDIA_TYPE))

        if (!bearerToken.isNullOrBlank()) {
            requestBuilder.header("Authorization", "Bearer $bearerToken")
        }

        okHttpClient.newCall(requestBuilder.build()).execute().use { response ->
            val bodyBytes = response.body?.bytes() ?: ByteArray(0)
            when (response.code) {
                200 -> {
                    val chain = parseCertificateChain(bodyBytes)
                    if (chain.isEmpty()) {
                        EstEnrollResult.Error(200, "Enrollment response contained no certificates")
                    } else {
                        EstEnrollResult.Enrolled(chain)
                    }
                }
                202 -> {
                    val retryAfter = response.header("Retry-After")?.trim()?.toLongOrNull()
                    EstEnrollResult.PendingApproval(retryAfter)
                }
                else -> EstEnrollResult.Error(
                    httpCode = response.code,
                    message = bodyBytes.toString(Charsets.UTF_8).ifBlank { response.message },
                )
            }
        }
    }

    private fun resolveEnrollUrl(input: String): String {
        val trimmed = input.trim().trimEnd('/')
        return if (trimmed.endsWith(SIMPLE_ENROLL_PATH)) {
            trimmed
        } else {
            "$trimmed$SIMPLE_ENROLL_PATH"
        }
    }

    private fun parseCertificateChain(body: ByteArray): Array<X509Certificate> {
        if (body.isEmpty()) return emptyArray()
        val factory = CertificateFactory.getInstance("X.509")
        val text = body.toString(Charsets.US_ASCII).trim()

        // 1. Plain PEM response (e.g., Cloudflare Worker or simple CA endpoint)
        if (text.contains("-----BEGIN CERTIFICATE-----")) {
            return factory.generateCertificates(ByteArrayInputStream(body))
                .filterIsInstance<X509Certificate>()
                .toTypedArray()
        }

        // 2. Base64-encoded PKCS#7 certs-only or single DER cert (RFC 7030 §4.2.3)
        val decoded = try {
            Base64.getMimeDecoder().decode(text)
        } catch (_: IllegalArgumentException) {
            body
        }
        return factory.generateCertificates(ByteArrayInputStream(decoded))
            .filterIsInstance<X509Certificate>()
            .toTypedArray()
    }
}
