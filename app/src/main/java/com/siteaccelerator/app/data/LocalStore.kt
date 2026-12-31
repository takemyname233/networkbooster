package com.siteaccelerator.app.data

import android.content.ContentValues
import android.content.Context
import android.database.sqlite.SQLiteDatabase
import android.database.sqlite.SQLiteOpenHelper
import com.siteaccelerator.engine.model.AddressFamily
import com.siteaccelerator.engine.model.FallbackLevel
import com.siteaccelerator.engine.model.MatchScope
import com.siteaccelerator.engine.model.NetworkPolicyPreset
import com.siteaccelerator.engine.model.ProbeResult
import com.siteaccelerator.engine.model.QueryPath
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.withContext
import java.util.concurrent.ConcurrentHashMap

sealed interface AddSiteResult {
    data class Added(val site: SiteRecord) : AddSiteResult
    data object Duplicate : AddSiteResult
}

class LocalStore(context: Context) {
    private val appContext = context.applicationContext
    private val helper = DbHelper(appContext)

    private val _sites = MutableStateFlow<List<SiteRecord>>(emptyList())
    val sites: StateFlow<List<SiteRecord>> = _sites.asStateFlow()

    private val _fallbacks = MutableStateFlow<List<FallbackRecord>>(emptyList())
    val fallbacks: StateFlow<List<FallbackRecord>> = _fallbacks.asStateFlow()

    private val _latestMeasurements = MutableStateFlow<Map<String, MeasurementRecord>>(emptyMap())
    val latestMeasurements: StateFlow<Map<String, MeasurementRecord>> = _latestMeasurements.asStateFlow()

    private val selectionCache = ConcurrentHashMap<String, SelectionRecord>()
    private val queryCounts = HashMap<String, Pair<Long, Int>>()
    private val globalProbeHosts = HashMap<String, MutableSet<String>>()

    init {
        loadInitialData()
    }

    private fun loadInitialData() {
        val db = helper.readableDatabase
        _sites.value = db.query("sites", null, null, null, null, null, "created_at ASC").use { cursor ->
            buildList {
                while (cursor.moveToNext()) add(cursor.toSite())
            }
        }
        _fallbacks.value = db.query(
            "fallback_events", null, null, null, null, null, "timestamp DESC, id DESC", "200",
        ).use { cursor ->
            buildList {
                while (cursor.moveToNext()) add(cursor.toFallback())
            }
        }
        val selections = db.query("selections", null, null, null, null, null, null).use { cursor ->
            buildList {
                while (cursor.moveToNext()) add(cursor.toSelection())
            }
        }
        for (selection in selections) {
            selectionCache[selectionKey(selection.host, selection.family, selection.fingerprintKey, selection.path)] = selection
        }
        val latest = db.query("measurements", null, null, null, null, null, "measured_at DESC, id DESC").use { cursor ->
            val map = LinkedHashMap<String, MeasurementRecord>()
            while (cursor.moveToNext()) {
                val record = cursor.toMeasurement()
                val key = measurementKey(record.host, record.family)
                if (!map.containsKey(key)) map[key] = record
            }
            map
        }
        _latestMeasurements.value = latest
    }

    // region 站点

    suspend fun addSite(
        input: String,
        host: String,
        baseDomain: String,
        scope: MatchScope,
        probeUrl: String?,
    ): AddSiteResult = withContext(Dispatchers.IO) {
        if (_sites.value.any { it.host == host }) return@withContext AddSiteResult.Duplicate
        val now = System.currentTimeMillis()
        val values = ContentValues().apply {
            put("input", input)
            put("host", host)
            put("base_domain", baseDomain)
            put("scope", scope.name)
            if (probeUrl == null) putNull("probe_url") else put("probe_url", probeUrl)
            put("created_at", now)
        }
        val id = helper.writableDatabase.insert("sites", null, values)
        if (id <= 0) return@withContext AddSiteResult.Duplicate
        reloadSites()
        val added = _sites.value.firstOrNull { it.id == id } ?: return@withContext AddSiteResult.Duplicate
        AddSiteResult.Added(added)
    }

    suspend fun updateSite(id: Long, scope: MatchScope, probeUrl: String?): Boolean = withContext(Dispatchers.IO) {
        val values = ContentValues().apply {
            put("scope", scope.name)
            if (probeUrl == null) putNull("probe_url") else put("probe_url", probeUrl)
        }
        val updated = helper.writableDatabase.update("sites", values, "id = ?", arrayOf(id.toString()))
        reloadSites()
        updated > 0
    }

    suspend fun deleteSite(id: Long) = withContext(Dispatchers.IO) {
        helper.writableDatabase.delete("sites", "id = ?", arrayOf(id.toString()))
        reloadSites()
    }

    private fun reloadSites() {
        _sites.value = helper.readableDatabase.query("sites", null, null, null, null, null, "created_at ASC").use { cursor ->
            buildList {
                while (cursor.moveToNext()) add(cursor.toSite())
            }
        }
    }

    fun ruleForHost(host: String): SiteRecord? {
        val h = host.lowercase().trimEnd('.')
        return _sites.value.firstOrNull { it.toRule().matches(h) }
    }

    // endregion

    // region 优选缓存

    fun getSelection(host: String, family: AddressFamily, fingerprintKey: String, path: QueryPath): SelectionRecord? {
        return selectionCache[selectionKey(host, family, fingerprintKey, path)]
    }

    /**
     * 上游解析失败时的“最后已知良好”地址：任意网络分片下该域名最近一次成功选中的 IP。
     */
    fun lastKnownGood(host: String, family: AddressFamily): String? {
        return selectionCache.values
            .filter { it.host == host && it.family == family && it.selectedIp != null }
            .maxByOrNull { it.measuredAt }
            ?.selectedIp
    }

    fun allSelections(): List<SelectionRecord> = selectionCache.values.toList()

    suspend fun upsertSelection(record: SelectionRecord) = withContext(Dispatchers.IO) {
        selectionCache[selectionKey(record.host, record.family, record.fingerprintKey, record.path)] = record
        val values = ContentValues().apply {
            put("host", record.host)
            put("family", record.family.name)
            put("fingerprint", record.fingerprintKey)
            put("path", record.path.name)
            if (record.selectedIp == null) putNull("selected_ip") else put("selected_ip", record.selectedIp)
            if (record.selectedScore == null) putNull("selected_score") else put("selected_score", record.selectedScore)
            put("switched_at", record.switchedAt)
            put("measured_at", record.measuredAt)
            put("original_ips", RecordJson.ipsToJson(record.originalIps))
            put("upstream_ttl", record.upstreamTtlSec)
            if (record.policyPreset == null) putNull("policy_preset") else put("policy_preset", record.policyPreset.name)
        }
        helper.writableDatabase.insertWithOnConflict("selections", null, values, SQLiteDatabase.CONFLICT_REPLACE)
        Unit
    }

    // endregion

    // region 测量记录

    suspend fun saveMeasurement(
        host: String,
        family: AddressFamily,
        fingerprintKey: String,
        measuredAt: Long,
        policyPreset: NetworkPolicyPreset?,
        selectedIp: String?,
        originalIps: List<String>,
        candidates: List<ProbeResult>,
    ): MeasurementRecord = withContext(Dispatchers.IO) {
        val values = ContentValues().apply {
            put("host", host)
            put("family", family.name)
            put("fingerprint", fingerprintKey)
            put("measured_at", measuredAt)
            if (policyPreset == null) putNull("policy_preset") else put("policy_preset", policyPreset.name)
            if (selectedIp == null) putNull("selected_ip") else put("selected_ip", selectedIp)
            put("original_ips", RecordJson.ipsToJson(originalIps))
            put("candidates_json", RecordJson.candidatesToJson(candidates))
        }
        val db = helper.writableDatabase
        val id = db.insert("measurements", null, values)
        db.execSQL(
            "DELETE FROM measurements WHERE host = ? AND id NOT IN " +
                "(SELECT id FROM measurements WHERE host = ? ORDER BY measured_at DESC, id DESC LIMIT 20)",
            arrayOf(host, host),
        )
        val record = MeasurementRecord(
            id = id,
            host = host,
            family = family,
            fingerprintKey = fingerprintKey,
            measuredAt = measuredAt,
            policyPreset = policyPreset,
            selectedIp = selectedIp,
            originalIps = originalIps,
            candidates = candidates,
        )
        val key = measurementKey(host, family)
        _latestMeasurements.value = _latestMeasurements.value.toMutableMap().apply { put(key, record) }
        record
    }

    fun latestForHost(host: String): MeasurementRecord? {
        val map = _latestMeasurements.value
        return map[measurementKey(host, AddressFamily.IPV4)]
            ?: map[measurementKey(host, AddressFamily.IPV6)]
    }

    // endregion

    // region 回退记录

    suspend fun recordFallback(host: String, level: FallbackLevel, detail: String) = withContext(Dispatchers.IO) {
        val db = helper.writableDatabase
        val values = ContentValues().apply {
            put("host", host)
            put("timestamp", System.currentTimeMillis())
            put("level", level.name)
            put("detail", detail)
        }
        db.insert("fallback_events", null, values)
        db.execSQL(
            "DELETE FROM fallback_events WHERE id NOT IN " +
                "(SELECT id FROM fallback_events ORDER BY timestamp DESC, id DESC LIMIT 200)",
        )
        _fallbacks.value = db.query(
            "fallback_events", null, null, null, null, null, "timestamp DESC, id DESC", "200",
        ).use { cursor ->
            buildList {
                while (cursor.moveToNext()) add(cursor.toFallback())
            }
        }
    }

    // endregion

    // region 本地计数与全局准入门槛

    @Synchronized
    fun recordAndGet24hCount(host: String, nowMs: Long): Int {
        val current = queryCounts[host]
        val next = if (current == null || nowMs - current.first > DAY_MS || nowMs < current.first) {
            nowMs to 1
        } else {
            current.first to (current.second + 1)
        }
        queryCounts[host] = next
        if (queryCounts.size > 2000) {
            queryCounts.entries.removeIf { nowMs - it.value.first > DAY_MS }
        }
        return next.second
    }

    /**
     * 全局模式每日探测域名上限（默认 50），按日去重；仅保存在内存，进程重启后重置。
     */
    @Synchronized
    fun tryAcquireGlobalProbeSlot(host: String, nowMs: Long): Boolean {
        val dayKey = (nowMs / DAY_MS).toString()
        globalProbeHosts.keys.removeIf { it != dayKey }
        val hosts = globalProbeHosts.getOrPut(dayKey) { HashSet() }
        if (host in hosts) return true
        if (hosts.size >= GLOBAL_DAILY_PROBE_LIMIT) return false
        hosts.add(host)
        return true
    }

    // endregion

    // region 清理

    suspend fun clearLocalData() = withContext(Dispatchers.IO) {
        val db = helper.writableDatabase
        db.delete("measurements", null, null)
        db.delete("selections", null, null)
        db.delete("fallback_events", null, null)
        selectionCache.clear()
        _latestMeasurements.value = emptyMap()
        _fallbacks.value = emptyList()
        Unit
    }

    // endregion

    private fun android.database.Cursor.toSite(): SiteRecord {
        return SiteRecord(
            id = getLong(getColumnIndexOrThrow("id")),
            input = getString(getColumnIndexOrThrow("input")),
            host = getString(getColumnIndexOrThrow("host")),
            baseDomain = getString(getColumnIndexOrThrow("base_domain")),
            scope = runCatching {
                MatchScope.valueOf(getString(getColumnIndexOrThrow("scope")))
            }.getOrDefault(MatchScope.HOST_ONLY),
            probeUrl = getColumnIndexOrThrow("probe_url").let { if (isNull(it)) null else getString(it) },
            createdAt = getLong(getColumnIndexOrThrow("created_at")),
        )
    }

    private fun android.database.Cursor.toFallback(): FallbackRecord {
        return FallbackRecord(
            id = getLong(getColumnIndexOrThrow("id")),
            host = getString(getColumnIndexOrThrow("host")),
            timestamp = getLong(getColumnIndexOrThrow("timestamp")),
            level = runCatching {
                FallbackLevel.valueOf(getString(getColumnIndexOrThrow("level")))
            }.getOrDefault(FallbackLevel.ENGINE_ERROR),
            detail = getString(getColumnIndexOrThrow("detail")),
        )
    }

    private fun android.database.Cursor.toSelection(): SelectionRecord {
        return SelectionRecord(
            host = getString(getColumnIndexOrThrow("host")),
            family = runCatching {
                AddressFamily.valueOf(getString(getColumnIndexOrThrow("family")))
            }.getOrDefault(AddressFamily.IPV4),
            fingerprintKey = getString(getColumnIndexOrThrow("fingerprint")),
            path = runCatching {
                QueryPath.valueOf(getString(getColumnIndexOrThrow("path")))
            }.getOrDefault(QueryPath.SPECIFIED),
            selectedIp = getColumnIndexOrThrow("selected_ip").let { if (isNull(it)) null else getString(it) },
            selectedScore = getColumnIndexOrThrow("selected_score").let { if (isNull(it)) null else getInt(it) },
            switchedAt = getLong(getColumnIndexOrThrow("switched_at")),
            measuredAt = getLong(getColumnIndexOrThrow("measured_at")),
            originalIps = RecordJson.ipsFromJson(getString(getColumnIndexOrThrow("original_ips"))),
            upstreamTtlSec = getInt(getColumnIndexOrThrow("upstream_ttl")),
            policyPreset = getColumnIndexOrThrow("policy_preset").let { index ->
                if (isNull(index)) null else runCatching { NetworkPolicyPreset.valueOf(getString(index)) }.getOrNull()
            },
        )
    }

    private fun android.database.Cursor.toMeasurement(): MeasurementRecord {
        return MeasurementRecord(
            id = getLong(getColumnIndexOrThrow("id")),
            host = getString(getColumnIndexOrThrow("host")),
            family = runCatching {
                AddressFamily.valueOf(getString(getColumnIndexOrThrow("family")))
            }.getOrDefault(AddressFamily.IPV4),
            fingerprintKey = getString(getColumnIndexOrThrow("fingerprint")),
            measuredAt = getLong(getColumnIndexOrThrow("measured_at")),
            policyPreset = getColumnIndexOrThrow("policy_preset").let { index ->
                if (isNull(index)) null else runCatching { NetworkPolicyPreset.valueOf(getString(index)) }.getOrNull()
            },
            selectedIp = getColumnIndexOrThrow("selected_ip").let { if (isNull(it)) null else getString(it) },
            originalIps = RecordJson.ipsFromJson(getString(getColumnIndexOrThrow("original_ips"))),
            candidates = RecordJson.candidatesFromJson(getString(getColumnIndexOrThrow("candidates_json"))),
        )
    }

    private fun selectionKey(host: String, family: AddressFamily, fingerprintKey: String, path: QueryPath): String =
        "$host|${family.name}|$fingerprintKey|${path.name}"

    private fun measurementKey(host: String, family: AddressFamily): String = "$host|${family.name}"

    private class DbHelper(context: Context) :
        SQLiteOpenHelper(context, "accelerator.db", null, 2) {
        override fun onCreate(db: SQLiteDatabase) {
            db.execSQL(
                """
                CREATE TABLE sites (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    input TEXT NOT NULL,
                    host TEXT NOT NULL,
                    base_domain TEXT NOT NULL,
                    scope TEXT NOT NULL,
                    probe_url TEXT,
                    created_at INTEGER NOT NULL
                )
                """.trimIndent(),
            )
            db.execSQL(
                """
                CREATE TABLE selections (
                    host TEXT NOT NULL,
                    family TEXT NOT NULL,
                    fingerprint TEXT NOT NULL,
                    path TEXT NOT NULL,
                    selected_ip TEXT,
                    selected_score INTEGER,
                    switched_at INTEGER NOT NULL,
                    measured_at INTEGER NOT NULL,
                    original_ips TEXT NOT NULL,
                    upstream_ttl INTEGER NOT NULL,
                    policy_preset TEXT,
                    PRIMARY KEY (host, family, fingerprint, path)
                )
                """.trimIndent(),
            )
            db.execSQL(
                """
                CREATE TABLE measurements (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    host TEXT NOT NULL,
                    family TEXT NOT NULL,
                    fingerprint TEXT NOT NULL,
                    measured_at INTEGER NOT NULL,
                    policy_preset TEXT,
                    selected_ip TEXT,
                    original_ips TEXT NOT NULL,
                    candidates_json TEXT NOT NULL
                )
                """.trimIndent(),
            )
            db.execSQL("CREATE INDEX idx_measurements_host ON measurements(host, measured_at)")
            db.execSQL(
                """
                CREATE TABLE fallback_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    host TEXT NOT NULL,
                    timestamp INTEGER NOT NULL,
                    level TEXT NOT NULL,
                    detail TEXT NOT NULL
                )
                """.trimIndent(),
            )
        }

        override fun onUpgrade(db: SQLiteDatabase, oldVersion: Int, newVersion: Int) {
            // 仅重建测量/缓存/回退表，保留用户添加的站点
            db.execSQL("DROP TABLE IF EXISTS selections")
            db.execSQL("DROP TABLE IF EXISTS measurements")
            db.execSQL("DROP TABLE IF EXISTS fallback_events")
            db.execSQL(
                """
                CREATE TABLE selections (
                    host TEXT NOT NULL,
                    family TEXT NOT NULL,
                    fingerprint TEXT NOT NULL,
                    path TEXT NOT NULL,
                    selected_ip TEXT,
                    selected_score INTEGER,
                    switched_at INTEGER NOT NULL,
                    measured_at INTEGER NOT NULL,
                    original_ips TEXT NOT NULL,
                    upstream_ttl INTEGER NOT NULL,
                    policy_preset TEXT,
                    PRIMARY KEY (host, family, fingerprint, path)
                )
                """.trimIndent(),
            )
            db.execSQL(
                """
                CREATE TABLE measurements (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    host TEXT NOT NULL,
                    family TEXT NOT NULL,
                    fingerprint TEXT NOT NULL,
                    measured_at INTEGER NOT NULL,
                    policy_preset TEXT,
                    selected_ip TEXT,
                    original_ips TEXT NOT NULL,
                    candidates_json TEXT NOT NULL
                )
                """.trimIndent(),
            )
            db.execSQL("CREATE INDEX idx_measurements_host ON measurements(host, measured_at)")
            db.execSQL(
                """
                CREATE TABLE fallback_events (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    host TEXT NOT NULL,
                    timestamp INTEGER NOT NULL,
                    level TEXT NOT NULL,
                    detail TEXT NOT NULL
                )
                """.trimIndent(),
            )
        }
    }

    private companion object {
        const val DAY_MS = 24 * 60 * 60 * 1000L
        const val GLOBAL_DAILY_PROBE_LIMIT = 50
    }
}
