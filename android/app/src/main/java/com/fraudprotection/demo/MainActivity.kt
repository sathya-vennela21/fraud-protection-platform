package com.fraudprotection.demo

import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import kotlinx.serialization.json.Json
import kotlinx.serialization.json.JsonObject
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

private val Teal = Color(0xFF176C64)
private val Ink = Color(0xFF17333D)
private val Pale = Color(0xFFF2F7F5)
private val Scheme = lightColorScheme(primary = Teal, onPrimary = Color.White, background = Pale, surface = Color.White, onSurface = Ink)

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent {
            MaterialTheme(colorScheme = Scheme) { ReportScreen(this@MainActivity) }
        }
    }
}

@Composable
private fun ReportScreen(activity: ComponentActivity) {
    var draft by remember { mutableStateOf(ReportDraft()) }
    var errors by remember { mutableStateOf(emptyList<String>()) }
    var preview by remember { mutableStateOf<String?>(null) }
    var networkExpanded by remember { mutableStateOf(false) }
    val repository = remember { MockReportRepository() }
    val scroll = rememberScrollState()
    val scope = rememberCoroutineScope()
    var workspaceId by remember { mutableStateOf("") }
    var accessToken by remember { mutableStateOf("") }
    var sending by remember { mutableStateOf(false) }
    var sendResult by remember { mutableStateOf("") }
    // The returned preview is scoped to the exact workspace, token and channel.
    var serverReview by remember(workspaceId, accessToken, draft.channel, draft.consent) { mutableStateOf<JsonObject?>(null) }

    fun update(next: ReportDraft) {
        if (sending) return
        draft = next
        errors = emptyList()
        preview = null
    }

    Surface(color = Pale, modifier = Modifier.fillMaxSize()) {
        Column(Modifier.fillMaxSize().safeDrawingPadding().imePadding()) {
            Row(
                Modifier.fillMaxWidth().background(Ink).padding(horizontal = 20.dp, vertical = 17.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Column(Modifier.weight(1f)) {
                    Text("Fraud Protection", color = Color.White, fontWeight = FontWeight.Bold, fontSize = 19.sp)
                    Text("Report a suspicious event", color = Color(0xFFBCD4D3), fontSize = 12.sp)
                }
                Surface(color = Color(0xFF20564F), shape = MaterialTheme.shapes.small) {
                    Text("DEMO", color = Color.White, fontWeight = FontWeight.Bold, fontSize = 10.sp, modifier = Modifier.padding(8.dp))
                }
            }
            Column(
                Modifier.fillMaxWidth().weight(1f).verticalScroll(scroll).padding(horizontal = 18.dp, vertical = 20.dp),
                verticalArrangement = Arrangement.spacedBy(14.dp),
            ) {
                Text("Tell us what you noticed", style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Bold, color = Ink)
                Text("Choose the source, add known details and preview the event.", style = MaterialTheme.typography.bodyMedium)
                Card(colors = CardDefaults.cardColors(containerColor = Color(0xFFE1F2EB))) {
                    Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        Text("Synthetic data only", color = Teal, fontWeight = FontWeight.Bold)
                        Text("No real OTPs, card details, passwords, messages or personal reports. Preview is local. Connected preview reviews a built-in example; confirm separately to store and assess.", style = MaterialTheme.typography.bodySmall)
                    }
                }
                Text("Where did it come from?", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.SemiBold)
                Channel.entries.chunked(2).forEach { pair ->
                    Row(Modifier.fillMaxWidth(), horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        pair.forEach { channel ->
                            val chosen = draft.channel == channel
                            FilterChip(
                                selected = chosen,
                                onClick = {
                                    if (!chosen) {
                                        update(ReportDraft(channel = channel, occurredAt = draft.occurredAt))
                                        networkExpanded = false
                                    }
                                },
                                label = { Text(channel.label) },
                                modifier = Modifier.weight(1f).testTag("channel-"+channel.wireName),
                            )
                        }
                    }
                }
                OutlinedButton(onClick = { update(draft.sample()); networkExpanded = draft.channel == Channel.WEB }, modifier = Modifier.fillMaxWidth()) {
                    Text("Fill fictional example")
                }
                FormCard("Source information") {
                    ReportField(draft.identifier, draft.channel.identifierLabel, { update(draft.copy(identifier = it)) }, maxLength = if(draft.channel == Channel.WEB) 2048 else 200)
                    if (draft.channel in listOf(Channel.SMS,Channel.EMAIL,Channel.NOTIFICATION))
                        ReportField(draft.link, "Link origin (optional)", { update(draft.copy(link = it)) }, maxLength = 2048)
                    ReportField(draft.application, "Originating app (optional)", { update(draft.copy(application = it)) })
                    ReportField(draft.occurredAt, "Occurrence time (ISO-8601 + offset)", { update(draft.copy(occurredAt = it)) })
                    if (draft.channel == Channel.CALL) {
                        ChoiceField("Direction", draft.direction, ReportDraft.DIRECTIONS, { update(draft.copy(direction=it)) })
                        ReportField(draft.duration, "Duration in seconds (optional)", { update(draft.copy(duration=it)) }, KeyboardType.Number, 5)
                    }
                    if (draft.channel == Channel.TRANSACTION) {
                        ReportField(draft.amountInr, "Amount in INR (optional)", { update(draft.copy(amountInr=it)) }, KeyboardType.Decimal, 15)
                        ReportField(draft.maskedReference, "Masked reference, e.g. ****1234", { update(draft.copy(maskedReference=it)) }, maxLength=20)
                    }
                }
                FormCard("Interaction context") {
                    ReportField(draft.claimedOrganisation, "Claimed organisation (optional)", { update(draft.copy(claimedOrganisation=it)) })
                    ChoiceField("What were you asked to do?", draft.requestedAction, ReportDraft.ACTIONS, { update(draft.copy(requestedAction=it)) })
                    ChoiceField("Information shared (type only)", draft.sensitiveInfoType, ReportDraft.INFO_TYPES, { update(draft.copy(sensitiveInfoType=it)) })
                }
                FormCard("Network observation (optional)") {
                    Text("Only enter a fictional IP/port that was actually supplied in the example. An IP is not verified attacker identity.", style = MaterialTheme.typography.bodySmall)
                    TextButton(onClick = { networkExpanded = !networkExpanded }) { Text(if(networkExpanded) "Hide network fields" else "Add network observation") }
                    if (networkExpanded) {
                        ReportField(draft.networkIp, "Observed host IP", { update(draft.copy(networkIp=it)) }, maxLength=45)
                        ReportField(draft.networkPort, "Port (optional)", { update(draft.copy(networkPort=it)) }, KeyboardType.Number, 5)
                        ChoiceField("Observed role", draft.networkRole, listOf("")+ReportDraft.NETWORK_ROLES, { update(draft.copy(networkRole=it)) })
                        ChoiceField("Protocol", draft.networkProtocol, ReportDraft.PROTOCOLS, { update(draft.copy(networkProtocol=it)) })
                        TextButton(onClick = { update(draft.copy(networkIp="",networkPort="",networkRole="",networkProtocol="unknown")); networkExpanded=false }) { Text("Clear network observation") }
                    }
                }
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Checkbox(checked = draft.consent, onCheckedChange = { update(draft.copy(consent=it)) }, modifier=Modifier.testTag("consent"))
                    Text("I confirm fictional data only; preview is local and sending requires a separate action.", style = MaterialTheme.typography.bodyMedium, modifier = Modifier.weight(1f))
                }
                if(errors.isNotEmpty()) Card(colors=CardDefaults.cardColors(containerColor=MaterialTheme.colorScheme.errorContainer)) {
                    Column(Modifier.padding(14.dp),verticalArrangement=Arrangement.spacedBy(5.dp)) {
                        Text("Please check your report", fontWeight=FontWeight.Bold)
                        errors.forEach { Text("• $it", style=MaterialTheme.typography.bodySmall) }
                    }
                }
                Button(
                    onClick = {
                        val issues = draft.validationErrors()
                        errors = issues
                        preview = if(issues.isEmpty()) repository.preview(draft) else null
                    },
                    modifier = Modifier.fillMaxWidth().heightIn(min=50.dp),
                ) { Text("Preview event submission", fontWeight = FontWeight.SemiBold) }
                preview?.let { payload ->
                    Card(colors=CardDefaults.cardColors(containerColor=Color(0xFFE1F2EB))) {
                        Column(Modifier.padding(14.dp), verticalArrangement=Arrangement.spacedBy(8.dp)) {
                            Text("Local preview ready", color=Teal, fontWeight=FontWeight.Bold)
                            Text("UEM v1.0 submission. Not sent, stored or assessed.", style=MaterialTheme.typography.bodySmall)
                            Text(payload, fontFamily=FontFamily.Monospace, fontSize=11.sp)
                        }
                    }
                }
                if (BuildConfig.DEBUG) FormCard("Local integration") {
                    Text("Create a workspace in the web dashboard. Paste its ID and use adb reverse tcp:8000 tcp:8000. Review the selected built-in example in the backend, then separately confirm storage and assessment. Edits are not transmitted.", style=MaterialTheme.typography.bodySmall)
                    ReportField(workspaceId, "Demo workspace ID", { if(!sending) { workspaceId=it; sendResult="" } }, maxLength=36, tag="workspace-id")
                    OutlinedTextField(
                        value=accessToken,
                        onValueChange={ accessToken=it.trim().take(128); sendResult="" },
                        label={ Text("Demo access token (protected mode)") },
                        singleLine=true,
                        visualTransformation=PasswordVisualTransformation(),
                        keyboardOptions=KeyboardOptions(keyboardType=KeyboardType.Password),
                        enabled=!sending,
                        modifier=Modifier.fillMaxWidth().testTag("access-token"),
                    )
                    Text("Leave blank for local SQLite mode. The protected-mode token exists only in this screen's memory.",style=MaterialTheme.typography.bodySmall)
                    Button(
                        enabled=!sending && draft.consent && runCatching { DemoApi.workspaceId(workspaceId); DemoApi.accessHeader(accessToken) }.isSuccess,
                        onClick={
                            val chosen = draft.channel
                            val workspace = workspaceId
                            val token = accessToken
                            sending = true
                            serverReview = null
                            sendResult = ""
                            scope.launch {
                                try {
                                    val review = withContext(Dispatchers.IO) { DemoApi.preview(workspace, chosen, token) }
                                    if(workspaceId==workspace && accessToken==token && draft.channel==chosen && draft.consent) {
                                        serverReview=review
                                        sendResult="Preview ready · nothing stored"
                                    }
                                } catch (e: kotlinx.coroutines.CancellationException) { throw e }
                                catch (_: Exception) { sendResult="Could not preview. Check the local backend and workspace." }
                                finally { sending = false }
                            }
                        },
                        modifier=Modifier.fillMaxWidth().testTag("preview-source-report"),
                    ) { Text("Preview built-in fictional example") }
                    serverReview?.let { review ->
                        Text("Metadata to store (unverified)", fontWeight=FontWeight.SemiBold)
                        Text(Json { prettyPrint=true }.encodeToString(JsonObject.serializer(), review.getValue("draft") as JsonObject),fontFamily=FontFamily.Monospace,fontSize=11.sp)
                        Button(
                            enabled=!sending && draft.consent,
                            onClick={
                                val workspace=workspaceId
                                val token=accessToken
                                sending=true
                                scope.launch {
                                    try {
                                        sendResult=withContext(Dispatchers.IO) { DemoApi.confirm(workspace,review,token) }
                                        serverReview=null
                                    } catch(e:kotlinx.coroutines.CancellationException) { throw e }
                                    catch(_:Exception) { sendResult="Could not confirm. Retry or preview again if expired." }
                                    finally { sending=false }
                                }
                            },
                            modifier=Modifier.fillMaxWidth().testTag("send-report"),
                        ) { Text(if(sending) "Working…" else "Confirm storage and assessment") }
                        OutlinedButton(onClick={serverReview=null;sendResult="Preview discarded"}, enabled=!sending,modifier=Modifier.fillMaxWidth()) { Text("Discard preview") }
                    }
                    if(sendResult.isNotBlank()) Text(sendResult,style=MaterialTheme.typography.bodySmall,modifier=Modifier.testTag("send-result"))
                    key(workspaceId,accessToken) { ThreatGuardMonitor(activity,workspaceId,accessToken) }
                }
                OutlinedButton(onClick = { update(ReportDraft(channel=draft.channel)); networkExpanded=false }, modifier=Modifier.fillMaxWidth()) { Text("Clear report") }
                Text("Local synthetic demo · Connected mode uses deterministic correlation and guidance", style=MaterialTheme.typography.bodySmall, color=Color(0xFF567179))
            }
        }
    }
}

@Composable
private fun FormCard(title: String, content: @Composable ColumnScope.() -> Unit) {
    Card(colors=CardDefaults.cardColors(containerColor=Color.White), modifier=Modifier.fillMaxWidth()) {
        Column(Modifier.padding(15.dp), verticalArrangement=Arrangement.spacedBy(10.dp)) {
            Text(title, fontWeight=FontWeight.SemiBold, style=MaterialTheme.typography.titleMedium)
            content()
        }
    }
}

@Composable
private fun ReportField(value: String, label: String, onChange: (String)->Unit, keyboard: KeyboardType=KeyboardType.Text, maxLength:Int=200, tag:String?=null) {
    OutlinedTextField(
        value=value, onValueChange={ if(it.length<=maxLength) onChange(it) },
        label={ Text(label) }, singleLine=true,
        keyboardOptions=KeyboardOptions(keyboardType=keyboard),
        modifier=Modifier.fillMaxWidth().then(if(tag!=null) Modifier.testTag(tag) else Modifier),
    )
}

@Composable
private fun ChoiceField(label: String, value: String, options: List<String>, onChange:(String)->Unit) {
    var expanded by remember { mutableStateOf(false) }
    Column {
        Text(label, style=MaterialTheme.typography.labelMedium, modifier=Modifier.padding(bottom=3.dp))
        Box(Modifier.fillMaxWidth()) {
            OutlinedButton(onClick={expanded=true}, modifier=Modifier.fillMaxWidth()) {
                Row(Modifier.fillMaxWidth(), horizontalArrangement=Arrangement.SpaceBetween) {
                    Text(value.ifBlank { "Select role" }.replace('_',' ')); Text("▾")
                }
            }
            DropdownMenu(expanded=expanded,onDismissRequest={expanded=false}) {
                options.forEach { option ->
                    DropdownMenuItem(text={Text(option.ifBlank{"Select role"}.replace('_',' '))},onClick={onChange(option);expanded=false})
                }
            }
        }
    }
}
