package com.fraudprotection.demo

import android.Manifest
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.testTag
import androidx.compose.ui.unit.dp
import androidx.core.app.NotificationCompat
import androidx.core.app.NotificationManagerCompat
import androidx.core.content.ContextCompat
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.withContext

private const val URGENT = "threatguard_demo_urgent"
private const val REVIEW = "threatguard_demo_review"

private fun notificationsAllowed(context: Context): Boolean =
    (Build.VERSION.SDK_INT < 33 || ContextCompat.checkSelfPermission(context, Manifest.permission.POST_NOTIFICATIONS) == PackageManager.PERMISSION_GRANTED) &&
        NotificationManagerCompat.from(context).areNotificationsEnabled()

/** One redacted summary per newly observed batch; not a delivery or mitigation guarantee. */
private fun postBatch(context: Context, workspace: String, pending: List<DemoAlert>): Boolean {
    if(pending.isEmpty() || !notificationsAllowed(context)) return false
    val manager = context.getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager ?: return false
    manager.createNotificationChannel(NotificationChannel(URGENT,"ThreatGuard demo urgent",NotificationManager.IMPORTANCE_HIGH))
    manager.createNotificationChannel(NotificationChannel(REVIEW,"ThreatGuard demo review",NotificationManager.IMPORTANCE_DEFAULT))
    val urgent = pending.any { it.priority=="protect_now" }
    val channel = if(urgent) URGENT else REVIEW
    if(manager.getNotificationChannel(channel)?.importance==NotificationManager.IMPORTANCE_NONE) return false
    val intent = Intent(context,MainActivity::class.java).addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP)
    val open = PendingIntent.getActivity(context,0,intent,PendingIntent.FLAG_IMMUTABLE or PendingIntent.FLAG_UPDATE_CURRENT)
    val notification = NotificationCompat.Builder(context,channel)
        .setSmallIcon(android.R.drawable.ic_dialog_alert)
        .setContentTitle(if(urgent) "ThreatGuard demo · Protect now" else "ThreatGuard demo · Review")
        .setContentText("New fictional alerts. Open the demo to review.")
        .setContentIntent(open)
        .setVisibility(NotificationCompat.VISIBILITY_PRIVATE)
        .setPublicVersion(NotificationCompat.Builder(context,channel)
            .setSmallIcon(android.R.drawable.ic_dialog_alert)
            .setContentTitle("ThreatGuard demo")
            .setContentText("Open the demo to review.")
            .build())
        .setAutoCancel(true)
        .build()
    return try {
        // Tags distinguish workspace and priority. No identifiers, tokens or evidence in notification content.
        if(!notificationsAllowed(context)) false
        else { manager.notify("threatguard-$workspace",if(urgent) 1 else 2,notification); true }
    } catch (_: SecurityException) { false }
}

private fun clearNotifications(context: Context, workspace: String) {
    val manager=context.getSystemService(Context.NOTIFICATION_SERVICE) as? NotificationManager ?: return
    manager.cancel("threatguard-$workspace",1)
    manager.cancel("threatguard-$workspace",2)
}

@Composable
internal fun ThreatGuardMonitor(activity: ComponentActivity, workspace: String, token: String) {
    var monitoring by remember { mutableStateOf(false) }
    var resumed by remember { mutableStateOf(activity.lifecycle.currentState.isAtLeast(Lifecycle.State.RESUMED)) }
    var feed by remember { mutableStateOf<DemoAlertFeed?>(null) }
    var notice by remember { mutableStateOf("") }
    var ack by remember { mutableStateOf<String?>(null) }
    var showAll by remember { mutableStateOf(false) }
    val seen=remember { mutableSetOf<String>() }
    val permission=rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { granted ->
        notice=if(granted) "Notification permission granted." else "OS notifications not enabled. In-app alerts still work."
    }
    val valid=runCatching { DemoApi.workspaceId(workspace); DemoApi.accessHeader(token) }.isSuccess
    DisposableEffect(activity,workspace) {
        val observer=LifecycleEventObserver { _,_ -> resumed=activity.lifecycle.currentState.isAtLeast(Lifecycle.State.RESUMED) }
        activity.lifecycle.addObserver(observer)
        onDispose {
            activity.lifecycle.removeObserver(observer)
            clearNotifications(activity,workspace)
        }
    }
    LaunchedEffect(monitoring,resumed,ack) {
        if(!monitoring||!resumed||!valid) return@LaunchedEffect
        val wanted=ack
        if(wanted!=null) {
            try {
                val revision=feed?.revision ?: return@LaunchedEffect
                feed=withContext(Dispatchers.IO) { ThreatGuardApi.acknowledge(workspace,token,wanted,revision) }
                notice="Alert reviewed; acknowledgement does not resolve a threat."
            } catch(e:CancellationException) { throw e }
            catch(_:Exception) { notice="Alert changed or backend unavailable. Review refreshed feed and retry." }
            finally { ack=null }
            return@LaunchedEffect
        }
        while(isActive) {
            try {
                val next=withContext(Dispatchers.IO) { ThreatGuardApi.fetch(workspace,token) }
                feed=next
                val fresh=next.newPending(seen)
                if(next.pending().isEmpty()) clearNotifications(activity,workspace)
                if(activity.lifecycle.currentState.isAtLeast(Lifecycle.State.RESUMED) && postBatch(activity,workspace,fresh)) seen.addAll(fresh.map { it.id })
                notice=if(notificationsAllowed(activity)) "Foreground alert feed connected." else "Foreground alert feed connected. OS notifications disabled."
            } catch(e:CancellationException) { throw e }
            catch(_:Exception) { notice="Alert feed unavailable. Retrying while the demo is open." }
            delay(4000)
        }
    }
    Column(verticalArrangement=Arrangement.spacedBy(8.dp)) {
        Text("ThreatGuard alerts",style=MaterialTheme.typography.titleMedium)
        Text("Opt in to poll only this fictional workspace while the app is in the foreground. No background monitoring, calls, SMS or payment blocking.",style=MaterialTheme.typography.bodySmall)
        if(!monitoring) Button(enabled=valid,modifier=Modifier.testTag("start-alerts"),onClick={
            monitoring=true
            if(Build.VERSION.SDK_INT>=33 && ContextCompat.checkSelfPermission(activity,Manifest.permission.POST_NOTIFICATIONS)!=PackageManager.PERMISSION_GRANTED) {
                permission.launch(Manifest.permission.POST_NOTIFICATIONS)
            }
        }) { Text("Start alert monitoring") }
        else OutlinedButton(modifier=Modifier.testTag("stop-alerts"),onClick={monitoring=false;ack=null;feed=null;notice="Alert monitoring stopped.";clearNotifications(activity,workspace)}) { Text("Stop alert monitoring") }
        if(monitoring && Build.VERSION.SDK_INT>=33 && !notificationsAllowed(activity)) {
            TextButton(modifier=Modifier.testTag("enable-notifications"),onClick={permission.launch(Manifest.permission.POST_NOTIFICATIONS)}) { Text("Enable OS notifications") }
        }
        if(notice.isNotBlank()) Text(notice,style=MaterialTheme.typography.bodySmall,modifier=Modifier.testTag("alert-status"))
        if(monitoring) feed?.let { current ->
            val pending=current.pending()
            Text("${pending.size} pending · ${current.alerts.size-pending.size} historical · Unverified",style=MaterialTheme.typography.bodySmall)
            if(pending.isEmpty()) Text("No pending alerts; this is not a safety verdict.",style=MaterialTheme.typography.bodySmall)
            (if(showAll) pending else pending.take(6)).forEach { alert ->
                key(alert.id) {
                    OutlinedCard(Modifier.fillMaxWidth()) {
                        Column(Modifier.padding(12.dp),verticalArrangement=Arrangement.spacedBy(5.dp)) {
                            Text(alert.priority.replace('_',' ').uppercase(),style=MaterialTheme.typography.labelSmall)
                            Text(alert.title,style=MaterialTheme.typography.titleSmall,modifier=Modifier.testTag("alert-title-"+alert.id))
                            Text(alert.instruction,style=MaterialTheme.typography.bodySmall)
                            Text("Report: ${alert.anchorEventId.take(8)} · Synthetic, unverified",style=MaterialTheme.typography.labelSmall)
                            TextButton(enabled=ack==null,onClick={ack=alert.id},modifier=Modifier.testTag("alert-ack-"+alert.id)) { Text("Acknowledge") }
                        }
                    }
                }
            }
            if(pending.size>6) TextButton(onClick={showAll=!showAll}) { Text(if(showAll) "Show fewer" else "Show all pending") }
        }
    }
}
