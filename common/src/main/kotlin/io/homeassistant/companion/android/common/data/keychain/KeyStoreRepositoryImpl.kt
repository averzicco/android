package io.homeassistant.companion.android.common.data.keychain

import android.content.Context
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import dagger.hilt.android.qualifiers.ApplicationContext
import java.io.File
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.KeyStore.PrivateKeyEntry
import java.security.PrivateKey
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.spec.ECGenParameterSpec
import java.util.Base64
import javax.inject.Inject
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import timber.log.Timber

internal class KeyStoreRepositoryImpl @Inject constructor(
    @ApplicationContext private val context: Context,
) : KeyStoreRepository {

    private companion object {
        /** Static alias because there is no way to ask the user for one on the watch. */
        private const val ALIAS = "TLSClientCertificate"
        private const val CHAIN_FILE_NAME = "mtls_client_chain.pem"
        private const val PENDING_URL_FILE_NAME = "mtls_pending_est_url.txt"
        private const val PENDING_CSR_FILE_NAME = "mtls_pending_csr.der"
        private const val PENDING_FP_FILE_NAME = "mtls_pending_fp.txt"
    }

    private val mutex = Mutex()

    /** Written under [mutex]; read lock-free through [provider] from non-suspending contexts like TLS handshakes. */
    @Volatile
    private var certificate: ClientCertificate? = null

    private val provider = object : ClientCertProvider {
        override val certificate: ClientCertificate?
            get() = this@KeyStoreRepositoryImpl.certificate
    }

    override suspend fun getClientCertProvider(): ClientCertProvider {
        if (certificate == null) {
            mutex.withLock {
                if (certificate == null) {
                    certificate = loadCertificate()
                }
            }
        }
        return provider
    }

    override suspend fun store(privateKey: PrivateKey, chain: Array<X509Certificate>): ClientCertificate? =
        mutex.withLock {
            clearExternalChainFile()
            storeCertificate(privateKey, chain)
            loadCertificate().also { certificate = it }
        }

    override suspend fun generateHardwareKeyPair(): KeyPair = mutex.withLock {
        withContext(Dispatchers.IO) {
            clearExternalChainFile()
            certificate = null
            if (isRobolectric()) {
                KeyPairGenerator.getInstance("EC").apply {
                    initialize(ECGenParameterSpec("secp256r1"))
                }.generateKeyPair()
            } else {
                generateAndroidKeyStoreEcKeyPair()
            }
        }
    }

    override suspend fun storeCertificateChain(chain: Array<X509Certificate>): ClientCertificate? =
        mutex.withLock {
            require(chain.isNotEmpty()) { "Certificate chain must not be empty" }
            writeExternalChainFile(chain)
            clearPendingFiles()
            loadCertificate().also { certificate = it }
        }

    override suspend fun savePendingEnrollment(pending: PendingEstEnrollment) = mutex.withLock {
        withContext(Dispatchers.IO) {
            File(context.filesDir, PENDING_URL_FILE_NAME).writeText(pending.estUrl, Charsets.UTF_8)
            File(context.filesDir, PENDING_CSR_FILE_NAME).writeBytes(pending.csrDer)
            File(context.filesDir, PENDING_FP_FILE_NAME).writeText(pending.csrFingerprint, Charsets.UTF_8)
        }
    }

    override suspend fun getPendingEnrollment(): PendingEstEnrollment? = mutex.withLock {
        withContext(Dispatchers.IO) {
            val urlFile = File(context.filesDir, PENDING_URL_FILE_NAME)
            val csrFile = File(context.filesDir, PENDING_CSR_FILE_NAME)
            val fpFile = File(context.filesDir, PENDING_FP_FILE_NAME)
            if (!urlFile.exists() || !csrFile.exists() || !fpFile.exists()) return@withContext null
            try {
                PendingEstEnrollment(
                    estUrl = urlFile.readText(Charsets.UTF_8),
                    csrDer = csrFile.readBytes(),
                    csrFingerprint = fpFile.readText(Charsets.UTF_8),
                )
            } catch (e: Exception) {
                Timber.e(e, "Exception reading pending EST enrollment")
                null
            }
        }
    }

    override suspend fun clearPendingEnrollment() = mutex.withLock {
        withContext(Dispatchers.IO) {
            clearPendingFiles()
        }
    }

    override suspend fun clear() = mutex.withLock {
        withContext(Dispatchers.IO) {
            certificate = null
            clearExternalChainFile()
            clearPendingFiles()
            try {
                val aks = keyStore().apply { load(null) }
                if (aks.containsAlias(ALIAS)) {
                    aks.deleteEntry(ALIAS)
                }
            } catch (e: Exception) {
                Timber.e(e, "Exception deleting KeyStore.Entry")
            }
        }
    }

    private fun generateAndroidKeyStoreEcKeyPair(): KeyPair {
        val generator = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC, "AndroidKeyStore")

        fun buildSpec(strongBox: Boolean): KeyGenParameterSpec =
            KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_SIGN)
                .setAlgorithmParameterSpec(ECGenParameterSpec("secp256r1"))
                .setDigests(
                    KeyProperties.DIGEST_NONE,
                    KeyProperties.DIGEST_SHA256,
                    KeyProperties.DIGEST_SHA384,
                    KeyProperties.DIGEST_SHA512,
                )
                .apply {
                    if (strongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                        setIsStrongBoxBacked(true)
                    }
                }
                .build()

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            try {
                generator.initialize(buildSpec(strongBox = true))
                return generator.generateKeyPair()
            } catch (e: StrongBoxUnavailableException) {
                Timber.d(e, "StrongBox unavailable, falling back to TEE AndroidKeyStore")
            }
        }

        generator.initialize(buildSpec(strongBox = false))
        return generator.generateKeyPair()
    }

    /** Must be called while holding [mutex]; runs the blocking [KeyStore] calls on [Dispatchers.IO]. */
    private suspend fun loadCertificate(): ClientCertificate? = withContext(Dispatchers.IO) {
        val aks = keyStore().apply { load(null) }
        if (!aks.containsAlias(ALIAS)) return@withContext null

        val entry = try {
            aks.getEntry(ALIAS, null) as PrivateKeyEntry
        } catch (e: Exception) {
            Timber.e(e, "Exception getting KeyStore.Entry")
            null
        } ?: return@withContext null

        val key = try {
            entry.privateKey
        } catch (e: Exception) {
            Timber.e(e, "Exception getting private key")
            null
        } ?: return@withContext null

        // If a hardware key was generated and is still awaiting EST approval, do NOT expose
        // AndroidKeyStore's self-signed placeholder certificate as an enrolled client cert.
        if (hasPendingFiles()) return@withContext null

        // Prefer externally stored signed chain (used for hardware-generated keys whose KeyStore
        // entry cannot have its self-signed placeholder cert overwritten via setEntry).
        val chain = readExternalChainFile() ?: try {
            @Suppress("UNCHECKED_CAST")
            entry.certificateChain as Array<X509Certificate>
        } catch (e: Exception) {
            Timber.e(e, "Exception getting certificate chain")
            null
        }

        if (!chain.isNullOrEmpty()) {
            ClientCertificate(key, chain)
        } else {
            null
        }
    }

    /** Must be called while holding [mutex]; runs the blocking [KeyStore] calls on [Dispatchers.IO]. */
    private suspend fun storeCertificate(key: PrivateKey, chain: Array<X509Certificate>) {
        withContext(Dispatchers.IO) {
            try {
                keyStore().apply {
                    load(null)
                    setEntry(ALIAS, PrivateKeyEntry(key, chain), null)
                }
            } catch (e: Exception) {
                Timber.e(e, "Exception storing KeyStore.Entry")
            }
        }
    }

    private suspend fun writeExternalChainFile(chain: Array<X509Certificate>) = withContext(Dispatchers.IO) {
        val encoder = Base64.getMimeEncoder(64, "\n".toByteArray(Charsets.US_ASCII))
        val pem = buildString {
            chain.forEach { cert ->
                append("-----BEGIN CERTIFICATE-----\n")
                append(encoder.encodeToString(cert.encoded))
                append("\n-----END CERTIFICATE-----\n")
            }
        }
        File(context.filesDir, CHAIN_FILE_NAME).writeText(pem, Charsets.US_ASCII)
    }

    private fun readExternalChainFile(): Array<X509Certificate>? {
        val file = File(context.filesDir, CHAIN_FILE_NAME)
        if (!file.exists()) return null
        return try {
            val factory = CertificateFactory.getInstance("X.509")
            file.inputStream().use { stream ->
                factory.generateCertificates(stream)
                    .filterIsInstance<X509Certificate>()
                    .toTypedArray()
                    .takeIf { it.isNotEmpty() }
            }
        } catch (e: Exception) {
            Timber.e(e, "Exception reading stored client certificate chain")
            null
        }
    }

    private fun clearExternalChainFile() {
        File(context.filesDir, CHAIN_FILE_NAME).delete()
    }

    private fun hasPendingFiles(): Boolean =
        File(context.filesDir, PENDING_CSR_FILE_NAME).exists()

    private fun clearPendingFiles() {
        File(context.filesDir, PENDING_URL_FILE_NAME).delete()
        File(context.filesDir, PENDING_CSR_FILE_NAME).delete()
        File(context.filesDir, PENDING_FP_FILE_NAME).delete()
    }

    private fun isRobolectric(): Boolean = "robolectric" == Build.FINGERPRINT

    private fun keyStore(): KeyStore = if (isRobolectric()) {
        KeyStore.getInstance(KeyStore.getDefaultType())
    } else {
        KeyStore.getInstance("AndroidKeyStore")
    }
}
