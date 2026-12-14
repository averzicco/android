package io.homeassistant.companion.android.onboarding.manualserver

import androidx.compose.foundation.Image
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.WindowInsets
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.safeDrawing
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardActions
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.focus.FocusRequester
import androidx.compose.ui.focus.focusRequester
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.res.stringResource
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import io.github.timoptr.mdiicons.Mdi
import io.github.timoptr.mdiicons.generated.Close
import io.github.timoptr.mdiicons.rememberImageVector
import io.homeassistant.companion.android.R
import io.homeassistant.companion.android.common.R as commonR
import io.homeassistant.companion.android.common.compose.composable.HAAccentButton
import io.homeassistant.companion.android.common.compose.composable.HATextField
import io.homeassistant.companion.android.common.compose.composable.HATopBar
import io.homeassistant.companion.android.common.compose.theme.HADimens
import io.homeassistant.companion.android.common.compose.theme.HATextStyle
import io.homeassistant.companion.android.common.compose.theme.HAThemeForPreview
import io.homeassistant.companion.android.common.compose.theme.LocalHAColorScheme
import io.homeassistant.companion.android.util.compose.HAPreviews
import java.net.URL
import kotlin.time.Duration.Companion.milliseconds
import kotlinx.coroutines.delay

private val delayBeforeError = 500.milliseconds

@Composable
internal fun ManualServerScreen(
    onBackClick: () -> Unit,
    onConnectTo: (URL) -> Unit,
    onHelpClick: suspend () -> Unit,
    viewModel: ManualServerViewModel,
    modifier: Modifier = Modifier,
) {
    val serverUrl by viewModel.serverUrlFlow.collectAsStateWithLifecycle()
    val isServerUrlValid by viewModel.isServerUrlValidFlow.collectAsStateWithLifecycle()
    val estUrl by viewModel.estUrlFlow.collectAsStateWithLifecycle()
    val estState by viewModel.estStateFlow.collectAsStateWithLifecycle()

    ManualServerScreen(
        onConnectClick = {
            val url = URL(serverUrl)
            onConnectTo(url)
        },
        onHelpClick = onHelpClick,
        onBackClick = onBackClick,
        serverUrl = serverUrl,
        onServerUrlChange = viewModel::onServerUrlChange,
        isServerUrlValid = isServerUrlValid,
        estUrl = estUrl,
        estState = estState,
        onEstUrlChange = viewModel::onEstUrlChange,
        onEnrollClick = viewModel::startHardwareMtlsEnrollment,
        onCheckStatusClick = viewModel::checkEnrollmentStatus,
        onDeleteCertClick = viewModel::deleteCertificate,
        modifier = modifier,
    )
}

@Composable
internal fun ManualServerScreen(
    isServerUrlValid: Boolean,
    onBackClick: () -> Unit,
    onConnectClick: () -> Unit,
    onHelpClick: suspend () -> Unit,
    onServerUrlChange: (String) -> Unit,
    serverUrl: String,
    estUrl: String = "",
    estState: EstUiState = EstUiState.Idle,
    onEstUrlChange: (String) -> Unit = {},
    onEnrollClick: () -> Unit = {},
    onCheckStatusClick: () -> Unit = {},
    onDeleteCertClick: () -> Unit = {},
    modifier: Modifier = Modifier,
) {
    Scaffold(
        modifier = modifier,
        topBar = { HATopBar(onHelpClick = onHelpClick, onBackClick = onBackClick) },
        contentWindowInsets = WindowInsets.safeDrawing,
    ) { contentPadding ->
        ManualServerContent(
            onConnectClick = onConnectClick,
            serverUrl = serverUrl,
            onServerUrlChange = onServerUrlChange,
            isServerUrlValid = isServerUrlValid,
            estUrl = estUrl,
            estState = estState,
            onEstUrlChange = onEstUrlChange,
            onEnrollClick = onEnrollClick,
            onCheckStatusClick = onCheckStatusClick,
            onDeleteCertClick = onDeleteCertClick,
            modifier = Modifier
                .padding(contentPadding),
        )
    }
}

@Composable
private fun ManualServerContent(
    isServerUrlValid: Boolean,
    onConnectClick: () -> Unit,
    onServerUrlChange: (String) -> Unit,
    serverUrl: String,
    estUrl: String,
    estState: EstUiState,
    onEstUrlChange: (String) -> Unit,
    onEnrollClick: () -> Unit,
    onCheckStatusClick: () -> Unit,
    onDeleteCertClick: () -> Unit,
    modifier: Modifier = Modifier,
) {
    Column(
        modifier = modifier
            .fillMaxSize()
            .padding(horizontal = HADimens.SPACE4)
            .verticalScroll(rememberScrollState()),
        horizontalAlignment = Alignment.CenterHorizontally,
        verticalArrangement = Arrangement.spacedBy(HADimens.SPACE6),
    ) {
        Image(
            modifier = Modifier
                .padding(top = HADimens.SPACE6),
            // Use painterResource instead of vector resource for API < 24 since it has gradients
            painter = painterResource(R.drawable.ic_manual_server),
            contentDescription = null,
        )
        Text(
            text = stringResource(commonR.string.manual_server_title),
            style = HATextStyle.Headline,
        )

        ServerUrlTextField(
            serverUrl = serverUrl,
            onServerUrlChange = onServerUrlChange,
            isServerUrlValid = isServerUrlValid,
            onConnectClick = onConnectClick,
        )

        HardwareMtlsEnrollmentSection(
            estUrl = estUrl,
            estState = estState,
            onEstUrlChange = onEstUrlChange,
            onEnrollClick = onEnrollClick,
            onCheckStatusClick = onCheckStatusClick,
            onDeleteCertClick = onDeleteCertClick,
        )

        Spacer(modifier = Modifier.weight(1f))

        HAAccentButton(
            text = stringResource(commonR.string.manual_server_connect),
            onClick = onConnectClick,
            enabled = isServerUrlValid,
            modifier = Modifier
                .fillMaxWidth()
                .padding(bottom = HADimens.SPACE6),
        )
    }
}

@Composable
private fun ServerUrlTextField(
    isServerUrlValid: Boolean,
    onConnectClick: () -> Unit,
    onServerUrlChange: (String) -> Unit,
    serverUrl: String,
    modifier: Modifier = Modifier,
) {
    val focusRequester = remember { FocusRequester() }
    var isError by remember { mutableStateOf(serverUrl.isNotEmpty() && !isServerUrlValid) }

    HATextField(
        value = serverUrl,
        onValueChange = onServerUrlChange,
        trailingIcon = {
            if (serverUrl.isNotEmpty()) {
                IconButton(onClick = { onServerUrlChange("") }) {
                    Icon(
                        imageVector = Mdi.Close.rememberImageVector(),
                        contentDescription = stringResource(commonR.string.clear_text),
                    )
                }
            }
        },
        placeholder = {
            Text(
                text = "http://homeassistant.local",
                style = HATextStyle.UserInput,
                color = LocalHAColorScheme.current.colorOnNeutralNormal,
            )
        },
        // Uri keyboard without autocorrection: keyboards with aggressive autocorrect rewrite
        // hostnames while they are typed (e.g. homeassistant.internal to home assistant.internal)
        keyboardOptions = KeyboardOptions(
            autoCorrectEnabled = false,
            keyboardType = KeyboardType.Uri,
            imeAction = ImeAction.Done,
        ),
        keyboardActions = KeyboardActions(
            onDone = {
                focusRequester.freeFocus()
                if (isServerUrlValid) {
                    onConnectClick()
                }
                // This is going to hide the keyboard and clear focus on the text field
                defaultKeyboardAction(ImeAction.Done)
            },
        ),
        supportingText = {
            if (isError) {
                Text(
                    text = stringResource(commonR.string.manual_server_wrong_url),
                    style = HATextStyle.BodyMedium.copy(color = LocalHAColorScheme.current.colorBorderDangerNormal),
                )
            }
        },
        isError = isError,
        maxLines = 1,
        modifier = modifier.focusRequester(focusRequester),
    )
    // Request focus on the text field when the screen is shown
    LaunchedEffect(Unit) {
        focusRequester.requestFocus()
    }

    // delay the display of the error if the user is typing
    LaunchedEffect(serverUrl) {
        if (serverUrl.isEmpty() || isServerUrlValid) {
            isError = false
            return@LaunchedEffect
        }
        delay(delayBeforeError)
        isError = true
    }
}

@Composable
private fun HardwareMtlsEnrollmentSection(
    estUrl: String,
    estState: EstUiState,
    onEstUrlChange: (String) -> Unit,
    onEnrollClick: () -> Unit,
    onCheckStatusClick: () -> Unit,
    onDeleteCertClick: () -> Unit,
) {
    Column(
        modifier = Modifier.fillMaxWidth(),
        verticalArrangement = Arrangement.spacedBy(HADimens.SPACE2),
    ) {
        Text(
            text = "Hardware mTLS Certificate (EST)",
            style = HATextStyle.BodyMedium,
        )
        when (estState) {
            EstUiState.Idle -> {
                HATextField(
                    value = estUrl,
                    onValueChange = onEstUrlChange,
                    placeholder = {
                        Text(
                            text = "https://enroll.example.com",
                            style = HATextStyle.UserInput,
                            color = LocalHAColorScheme.current.colorOnNeutralNormal,
                        )
                    },
                    keyboardOptions = KeyboardOptions(
                        autoCorrectEnabled = false,
                        keyboardType = KeyboardType.Uri,
                        imeAction = ImeAction.Done,
                    ),
                    maxLines = 1,
                    modifier = Modifier.fillMaxWidth(),
                )
                HAAccentButton(
                    text = "Enroll Hardware Client Cert",
                    onClick = onEnrollClick,
                    enabled = estUrl.isNotBlank(),
                    modifier = Modifier.fillMaxWidth(),
                )
            }
            EstUiState.Generating -> {
                Text(
                    text = "Generating hardware ECDSA P-256 key & CSR...",
                    style = HATextStyle.BodyMedium,
                )
            }
            is EstUiState.PendingApproval -> {
                Text(
                    text = if (estState.isChecking) {
                        "Checking enrollment status...\nCSR SHA-256:\n${estState.csrFingerprint}"
                    } else {
                        "Pending admin approval.\nCSR SHA-256:\n${estState.csrFingerprint}"
                    },
                    style = HATextStyle.BodyMedium,
                )
                if (estState.lastError != null) {
                    Text(
                        text = "Last check failed: ${estState.lastError}",
                        style = HATextStyle.BodyMedium.copy(
                            color = LocalHAColorScheme.current.colorBorderDangerNormal,
                        ),
                    )
                }
                HAAccentButton(
                    text = "Check Status",
                    onClick = onCheckStatusClick,
                    enabled = !estState.isChecking,
                    modifier = Modifier.fillMaxWidth(),
                )
                HAAccentButton(
                    text = "Cancel & Delete Pending Key",
                    onClick = onDeleteCertClick,
                    modifier = Modifier.fillMaxWidth(),
                )
            }
            is EstUiState.Enrolled -> {
                Text(
                    text = "Enrolled: ${estState.subject}\nExpires: ${estState.expiresAt}",
                    style = HATextStyle.BodyMedium,
                )
                HAAccentButton(
                    text = "Delete Certificate",
                    onClick = onDeleteCertClick,
                    modifier = Modifier.fillMaxWidth(),
                )
            }
            is EstUiState.Error -> {
                HATextField(
                    value = estUrl,
                    onValueChange = onEstUrlChange,
                    placeholder = {
                        Text(
                            text = "https://enroll.example.com",
                            style = HATextStyle.UserInput,
                            color = LocalHAColorScheme.current.colorOnNeutralNormal,
                        )
                    },
                    keyboardOptions = KeyboardOptions(
                        autoCorrectEnabled = false,
                        keyboardType = KeyboardType.Uri,
                        imeAction = ImeAction.Done,
                    ),
                    maxLines = 1,
                    modifier = Modifier.fillMaxWidth(),
                )
                Text(
                    text = "Enrollment error: ${estState.message}",
                    style = HATextStyle.BodyMedium.copy(color = LocalHAColorScheme.current.colorBorderDangerNormal),
                )
                HAAccentButton(
                    text = "Enroll Hardware Client Cert",
                    onClick = onEnrollClick,
                    enabled = estUrl.isNotBlank(),
                    modifier = Modifier.fillMaxWidth(),
                )
            }
        }
    }
}

@HAPreviews
@Composable
private fun ManualServerScreenPreview() {
    HAThemeForPreview {
        ManualServerScreen(
            onConnectClick = {},
            onHelpClick = {},
            onBackClick = {},
            serverUrl = "hello",
            onServerUrlChange = {},
            isServerUrlValid = true,
        )
    }
}
