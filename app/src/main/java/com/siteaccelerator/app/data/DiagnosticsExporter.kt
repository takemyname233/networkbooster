package com.siteaccelerator.app.data

import android.content.Context
import android.os.Build
import com.siteaccelerator.app.core.AppRuntime
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale

/**
 * 诊断信息的本地导出（仅由用户主动触发）。
 * 内容只包含站点域名、测量值、优选缓存、回退记录与网络概况；
 * 不包含网页内容、查询日志与用户输入的完整 URL（自定义探测 URL 只记录是否配置）。
 */
object DiagnosticsExporter {
    fun export(context: Context, runtime: AppRuntime): File? {
        return try {
            val json = buildJson(context, runtime).toString(2)
            val dir = File(context.cacheDir, "diagnostics").apply { mkdirs() }
            val stamp = SimpleDateFormat("yyyyMMdd-HHmmss", Locale.US).format(Date())
            val file = File(dir, "siteaccelerator-diagnostics-$stamp.json")
            file.writeText(json, Charsets.UTF_8)
            file
        } catch (_: Exception) {
            null
        }
    }

    private fun buildJson(context: Context, runtime: AppRuntime): JSONObject {
        val settings = runtime.settingsStore.state.value
        val snapshot = runtime.networkMonitor.snapshot.value
        val packageInfo = runCatching {
            context.packageManager.getPackageInfo(context.packageName, 0)
        }.getOrNull()

        val root = JSONObject()
        root.put("generatedAt", System.currentTimeMillis())
        root.put(
            "app",
            JSONObject()
                .put("package", context.packageName)
                .put("versionName", packageInfo?.versionName ?: "")
                .put("versionCode", packageInfo?.longVersionCode ?: 0L)
                .put("androidRelease", Build.VERSION.RELEASE)
                .put("sdkInt", Build.VERSION.SDK_INT)
                .put("device", "${Build.MANUFACTURER} ${Build.MODEL}"),
        )
        root.put(
            "network",
            JSONObject()
                .put("available", snapshot.available)
                .put("kind", snapshot.kind.name)
                .put("fingerprint", snapshot.fingerprint.key)
                .put("ipv6Available", snapshot.ipv6Available)
                .put("weak", snapshot.weak)
                .put("privateDnsActive", snapshot.privateDnsActive)
                .put("strictPrivateDns", snapshot.strictPrivateDns),
        )
        root.put(
            "settings",
            JSONObject()
                .put("mode", settings.mode.name)
                .put("cellularDownloadEnabled", settings.cellularDownloadEnabled)
                .put("savingsMode", settings.savingsMode),
        )

        val sitesArray = JSONArray()
        for (site in runtime.store.sites.value) {
            sitesArray.put(
                JSONObject()
                    .put("host", site.host)
                    .put("baseDomain", site.baseDomain)
                    .put("scope", site.scope.name)
                    .put("hasCustomProbeUrl", !site.probeUrl.isNullOrBlank())
                    .put("createdAt", site.createdAt),
            )
        }
        root.put("sites", sitesArray)

        val measurementsArray = JSONArray()
        for (record in runtime.store.latestMeasurements.value.values) {
            measurementsArray.put(
                JSONObject()
                    .put("host", record.host)
                    .put("family", record.family.name)
                    .put("fingerprint", record.fingerprintKey)
                    .put("measuredAt", record.measuredAt)
                    .put("policyPreset", record.policyPreset?.name ?: JSONObject.NULL)
                    .put("selectedIp", record.selectedIp ?: JSONObject.NULL)
                    .put("originalIps", JSONArray(record.originalIps))
                    .put("candidates", JSONArray(RecordJson.candidatesToJson(record.candidates))),
            )
        }
        root.put("latestMeasurements", measurementsArray)

        val selectionsArray = JSONArray()
        for (selection in runtime.store.allSelections()) {
            selectionsArray.put(
                JSONObject()
                    .put("host", selection.host)
                    .put("family", selection.family.name)
                    .put("fingerprint", selection.fingerprintKey)
                    .put("path", selection.path.name)
                    .put("selectedIp", selection.selectedIp ?: JSONObject.NULL)
                    .put("selectedScore", selection.selectedScore ?: JSONObject.NULL)
                    .put("switchedAt", selection.switchedAt)
                    .put("measuredAt", selection.measuredAt)
                    .put("policyPreset", selection.policyPreset?.name ?: JSONObject.NULL),
            )
        }
        root.put("selections", selectionsArray)

        val fallbackArray = JSONArray()
        for (event in runtime.store.fallbacks.value.take(50)) {
            fallbackArray.put(
                JSONObject()
                    .put("host", event.host)
                    .put("timestamp", event.timestamp)
                    .put("level", event.level.name)
                    .put("detail", event.detail),
            )
        }
        root.put("fallbacks", fallbackArray)
        return root
    }
}
