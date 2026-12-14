package io.homeassistant.companion.android.common.data.keychain

import java.io.ByteArrayOutputStream
import java.security.KeyPair
import java.security.MessageDigest
import java.security.Signature
import java.util.Base64

/**
 * Generated PKCS#10 Certificate Signing Request (RFC 2986) for an ECDSA P-256 key pair.
 */
data class GeneratedCsr(
    val der: ByteArray,
    val pem: String,
    /** Colon-separated SHA-256 fingerprint of the public key (SPKI) for human approval checks. */
    val publicKeyFingerprint: String,
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is GeneratedCsr) return false
        return der.contentEquals(other.der) &&
            pem == other.pem &&
            publicKeyFingerprint == other.publicKeyFingerprint
    }

    override fun hashCode(): Int {
        var result = der.contentHashCode()
        result = 31 * result + pem.hashCode()
        result = 31 * result + publicKeyFingerprint.hashCode()
        return result
    }
}

/**
 * Minimal, dependency-free PKCS#10 (RFC 2986) CSR builder for ECDSA P-256 (`SHA256withECDSA`).
 *
 * Works identically with hardware-backed `AndroidKeyStore` keys and standard JVM `KeyPair`s.
 */
object Pkcs10CsrGenerator {

    private const val SIGNATURE_ALGORITHM = "SHA256withECDSA"

    // OID 2.5.4.3 (id-at-commonName)
    private val OID_COMMON_NAME = byteArrayOf(0x06, 0x03, 0x55, 0x04, 0x03)

    // SEQUENCE { OID 1.2.840.10045.4.3.2 (ecdsa-with-SHA256) } — no NULL params per RFC 5758
    private val ALGO_ECDSA_WITH_SHA256 = derSequence(
        byteArrayOf(0x06, 0x08, 0x2A, 0x86.toByte(), 0x48, 0xCE.toByte(), 0x3D, 0x04, 0x03, 0x02),
    )

    fun generate(keyPair: KeyPair, commonName: String): GeneratedCsr {
        require(commonName.isNotBlank()) { "Common name must not be blank" }

        val version = derTlv(0x02, byteArrayOf(0x00)) // INTEGER 0 (v1)
        val subject = buildSubjectCn(commonName)
        val subjectPublicKeyInfo = keyPair.public.encoded
        val attributes = byteArrayOf(0xA0.toByte(), 0x00) // [0] IMPLICIT empty Attributes

        val certRequestInfo = derSequence(version, subject, subjectPublicKeyInfo, attributes)

        val signatureBytes = Signature.getInstance(SIGNATURE_ALGORITHM).apply {
            initSign(keyPair.private)
            update(certRequestInfo)
        }.sign()

        val csrDer = derSequence(
            certRequestInfo,
            ALGO_ECDSA_WITH_SHA256,
            derBitString(signatureBytes),
        )

        val base64 = Base64.getMimeEncoder(64, "\n".toByteArray(Charsets.US_ASCII))
            .encodeToString(csrDer)
        val pem = "-----BEGIN CERTIFICATE REQUEST-----\n$base64\n-----END CERTIFICATE REQUEST-----\n"

        val spkiDigest = MessageDigest.getInstance("SHA-256").digest(subjectPublicKeyInfo)
        val fingerprint = spkiDigest.joinToString(":") { "%02X".format(it) }

        return GeneratedCsr(der = csrDer, pem = pem, publicKeyFingerprint = fingerprint)
    }

    private fun buildSubjectCn(commonName: String): ByteArray {
        val utf8Value = derTlv(0x0C, commonName.toByteArray(Charsets.UTF_8))
        val attrTypeAndValue = derSequence(OID_COMMON_NAME, utf8Value)
        val rdn = derTlv(0x31, attrTypeAndValue) // SET
        return derSequence(rdn)
    }

    private fun derSequence(vararg elements: ByteArray): ByteArray {
        val body = ByteArrayOutputStream()
        elements.forEach { body.write(it) }
        return derTlv(0x30, body.toByteArray())
    }

    private fun derBitString(bytes: ByteArray): ByteArray {
        val body = ByteArray(bytes.size + 1)
        body[0] = 0x00 // 0 unused bits
        System.arraycopy(bytes, 0, body, 1, bytes.size)
        return derTlv(0x03, body)
    }

    private fun derTlv(tag: Int, value: ByteArray): ByteArray {
        val out = ByteArrayOutputStream()
        out.write(tag)
        writeDerLength(out, value.size)
        out.write(value)
        return out.toByteArray()
    }

    private fun writeDerLength(out: ByteArrayOutputStream, length: Int) {
        when {
            length < 0x80 -> out.write(length)
            length <= 0xFF -> {
                out.write(0x81)
                out.write(length)
            }
            length <= 0xFFFF -> {
                out.write(0x82)
                out.write((length shr 8) and 0xFF)
                out.write(length and 0xFF)
            }
            else -> {
                out.write(0x83)
                out.write((length shr 16) and 0xFF)
                out.write((length shr 8) and 0xFF)
                out.write(length and 0xFF)
            }
        }
    }
}
