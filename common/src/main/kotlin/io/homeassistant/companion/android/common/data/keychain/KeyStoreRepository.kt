package io.homeassistant.companion.android.common.data.keychain

import java.security.KeyPair
import java.security.PrivateKey
import java.security.cert.X509Certificate

/** Persisted state for an in-flight EST CSR enrollment awaiting manual admin approval. */
data class PendingEstEnrollment(
    val estUrl: String,
    val csrDer: ByteArray,
    val csrFingerprint: String,
) {
    override fun equals(other: Any?): Boolean =
        this === other || (
            other is PendingEstEnrollment &&
                estUrl == other.estUrl &&
                csrDer.contentEquals(other.csrDer) &&
                csrFingerprint == other.csrFingerprint
            )

    override fun hashCode(): Int {
        var result = estUrl.hashCode()
        result = 31 * result + csrDer.contentHashCode()
        result = 31 * result + csrFingerprint.hashCode()
        return result
    }
}

/**
 * Client certificate stored in the app's own Android KeyStore, used both for Wear OS and for
 * hardware-backed mTLS keys enrolled directly on the device.
 */
interface KeyStoreRepository {

    /** Returns the live view of the certificate, loading it from the KeyStore when it is not loaded yet. */
    suspend fun getClientCertProvider(): ClientCertProvider

    /**
     * Stores an imported key + certificate chain and loads it, replacing any previously loaded one.
     *
     * @return the loaded certificate, or `null` when storing failed.
     */
    suspend fun store(privateKey: PrivateKey, chain: Array<X509Certificate>): ClientCertificate?

    /**
     * Generates a non-exportable ECDSA P-256 key pair directly inside the Android KeyStore
     * (preferring StrongBox when available, falling back to TEE).
     */
    suspend fun generateHardwareKeyPair(): KeyPair

    /**
     * Stores a signed certificate chain for the hardware-backed private key previously generated
     * with [generateHardwareKeyPair], and makes it immediately available on [getClientCertProvider].
     */
    suspend fun storeCertificateChain(chain: Array<X509Certificate>): ClientCertificate?

    /** Persists a pending EST enrollment so status can be checked even after app restart or error. */
    suspend fun savePendingEnrollment(pending: PendingEstEnrollment)

    /** Loads any pending EST enrollment, or `null` if none is saved. */
    suspend fun getPendingEnrollment(): PendingEstEnrollment?

    /** Clears only the saved pending EST enrollment metadata. */
    suspend fun clearPendingEnrollment()

    /** Deletes the stored key, certificate chain, and any pending enrollment. */
    suspend fun clear()
}
