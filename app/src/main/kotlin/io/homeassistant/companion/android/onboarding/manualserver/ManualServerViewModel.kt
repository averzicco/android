package io.homeassistant.companion.android.onboarding.manualserver

import android.os.Build
import android.webkit.URLUtil
import android.webkit.WebView
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import dagger.hilt.android.lifecycle.HiltViewModel
import io.homeassistant.companion.android.common.data.keychain.EstEnrollResult
import io.homeassistant.companion.android.common.data.keychain.EstEnrollmentClient
import io.homeassistant.companion.android.common.data.keychain.KeyStoreRepository
import io.homeassistant.companion.android.common.data.keychain.PendingEstEnrollment
import io.homeassistant.companion.android.common.data.keychain.Pkcs10CsrGenerator
import java.net.URL
import java.security.MessageDigest
import java.text.DateFormat
import javax.inject.Inject
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import okhttp3.OkHttpClient

internal sealed interface EstUiState {
    data object Idle : EstUiState
    data object Generating : EstUiState
    data class PendingApproval(
        val csrFingerprint: String,
        val isChecking: Boolean = false,
        val lastError: String? = null,
    ) : EstUiState

    data class Enrolled(val subject: String, val expiresAt: String) : EstUiState
    data class Error(val message: String) : EstUiState
}

@HiltViewModel
internal class ManualServerViewModel @Inject constructor(
    private val keyStoreRepository: KeyStoreRepository,
) : ViewModel() {
    private val serverUrlMutableFlow = MutableStateFlow("")
    val serverUrlFlow = serverUrlMutableFlow.asStateFlow()

    private val isServerUrlValidMutableFlow = MutableStateFlow(false)
    val isServerUrlValidFlow = isServerUrlValidMutableFlow.asStateFlow()

    private val estUrlMutableFlow = MutableStateFlow("")
    val estUrlFlow = estUrlMutableFlow.asStateFlow()

    private val estStateMutableFlow = MutableStateFlow<EstUiState>(EstUiState.Idle)
    val estStateFlow = estStateMutableFlow.asStateFlow()

    private var enrollmentJob: Job? = null

    init {
        refreshCertificateState()
    }

    private fun refreshCertificateState() {
        viewModelScope.launch(Dispatchers.IO) {
            val existing = keyStoreRepository.getClientCertProvider().certificate
            if (existing != null && existing.chain.isNotEmpty()) {
                val leaf = existing.chain.first()
                estStateMutableFlow.value = EstUiState.Enrolled(
                    subject = leaf.subjectX500Principal.name,
                    expiresAt = DateFormat.getDateInstance().format(leaf.notAfter),
                )
                return@launch
            }
            val pending = keyStoreRepository.getPendingEnrollment()
            if (pending != null) {
                estUrlMutableFlow.value = pending.estUrl
                estStateMutableFlow.value = EstUiState.PendingApproval(
                    csrFingerprint = pending.csrFingerprint,
                    isChecking = false,
                )
            }
        }
    }

    fun onServerUrlChange(url: String) {
        serverUrlMutableFlow.update { url }
        validateServerUrl(url)
    }

    fun onEstUrlChange(url: String) {
        estUrlMutableFlow.update { url }
    }

    fun startHardwareMtlsEnrollment() {
        val url = estUrlMutableFlow.value.trim()
        if (url.isBlank()) {
            estStateMutableFlow.value = EstUiState.Error("Enter an EST enrollment URL first")
            return
        }

        enrollmentJob?.cancel()
        enrollmentJob = viewModelScope.launch(Dispatchers.IO) {
            estStateMutableFlow.value = EstUiState.Generating
            try {
                val keyPair = keyStoreRepository.generateHardwareKeyPair()
                val commonName = Build.MODEL?.takeIf { it.isNotBlank() } ?: "home-assistant-android"
                val csr = Pkcs10CsrGenerator.generate(keyPair, commonName)
                val csrFingerprint = MessageDigest.getInstance("SHA-256")
                    .digest(csr.der)
                    .joinToString(":") { "%02X".format(it) }

                val pending = PendingEstEnrollment(
                    estUrl = url,
                    csrDer = csr.der,
                    csrFingerprint = csrFingerprint,
                )
                keyStoreRepository.savePendingEnrollment(pending)
                pollPendingEnrollment(pending)
            } catch (e: Exception) {
                estStateMutableFlow.value = EstUiState.Error(e.message ?: e::class.simpleName.orEmpty())
            }
        }
    }

    fun checkEnrollmentStatus() {
        enrollmentJob?.cancel()
        enrollmentJob = viewModelScope.launch(Dispatchers.IO) {
            val pending = keyStoreRepository.getPendingEnrollment()
            if (pending == null) {
                estStateMutableFlow.value = EstUiState.Idle
                return@launch
            }
            pollPendingEnrollment(pending)
        }
    }

    private suspend fun pollPendingEnrollment(pending: PendingEstEnrollment) {
        val client = EstEnrollmentClient(OkHttpClient())
        while (viewModelScope.isActive) {
            estStateMutableFlow.value = EstUiState.PendingApproval(
                csrFingerprint = pending.csrFingerprint,
                isChecking = true,
                lastError = null,
            )
            try {
                when (val result = client.simpleEnroll(pending.estUrl, pending.csrDer)) {
                    is EstEnrollResult.PendingApproval -> {
                        estStateMutableFlow.value = EstUiState.PendingApproval(
                            csrFingerprint = pending.csrFingerprint,
                            isChecking = false,
                        )
                        val waitSeconds = (result.retryAfterSeconds ?: 5L).coerceIn(2L, 30L)
                        delay(waitSeconds * 1000L)
                    }
                    is EstEnrollResult.Enrolled -> {
                        val stored = keyStoreRepository.storeCertificateChain(result.chain)
                        if (stored != null) {
                            withContext(Dispatchers.Main) {
                                WebView.clearClientCertPreferences(null)
                            }
                            val leaf = result.chain.first()
                            estStateMutableFlow.value = EstUiState.Enrolled(
                                subject = leaf.subjectX500Principal.name,
                                expiresAt = DateFormat.getDateInstance().format(leaf.notAfter),
                            )
                        } else {
                            estStateMutableFlow.value = EstUiState.PendingApproval(
                                csrFingerprint = pending.csrFingerprint,
                                isChecking = false,
                                lastError = "Failed to store signed certificate",
                            )
                        }
                        return
                    }
                    is EstEnrollResult.Error -> {
                        estStateMutableFlow.value = EstUiState.PendingApproval(
                            csrFingerprint = pending.csrFingerprint,
                            isChecking = false,
                            lastError = "HTTP ${result.httpCode}: ${result.message}",
                        )
                        return
                    }
                }
            } catch (e: Exception) {
                estStateMutableFlow.value = EstUiState.PendingApproval(
                    csrFingerprint = pending.csrFingerprint,
                    isChecking = false,
                    lastError = e.message ?: e::class.simpleName.orEmpty(),
                )
                return
            }
        }
    }

    fun deleteCertificate() {
        enrollmentJob?.cancel()
        viewModelScope.launch(Dispatchers.IO) {
            keyStoreRepository.clear()
            withContext(Dispatchers.Main) {
                WebView.clearClientCertPreferences(null)
            }
            estStateMutableFlow.value = EstUiState.Idle
        }
    }

    private fun validateServerUrl(url: String) {
        isServerUrlValidMutableFlow.update {
            URLUtil.isValidUrl(url) && runCatching { URL(url) }.isSuccess
        }
    }
}
