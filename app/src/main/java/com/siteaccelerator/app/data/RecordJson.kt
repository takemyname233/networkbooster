package com.siteaccelerator.app.data

import com.siteaccelerator.engine.model.AddressFamily
import com.siteaccelerator.engine.model.Candidate
import com.siteaccelerator.engine.model.DownloadResult
import com.siteaccelerator.engine.model.ProbeResult
import com.siteaccelerator.engine.model.QuicProbeResult
import com.siteaccelerator.engine.model.TcpSample
import com.siteaccelerator.engine.model.TlsResult
import org.json.JSONArray
import org.json.JSONObject

object RecordJson {
    fun ipsToJson(ips: List<String>): String = JSONArray(ips).toString()

    fun ipsFromJson(text: String): List<String> {
        return try {
            val array = JSONArray(text)
            (0 until array.length()).mapNotNull { array.optString(it).takeIf { s -> s.isNotBlank() } }
        } catch (_: Exception) {
            emptyList()
        }
    }

    fun candidatesToJson(candidates: List<ProbeResult>): String {
        val array = JSONArray()
        for (candidate in candidates) {
            array.put(candidateToJson(candidate))
        }
        return array.toString()
    }

    private fun candidateToJson(candidate: ProbeResult): JSONObject {
        val obj = JSONObject()
        obj.put("ip", candidate.candidate.ip)
        obj.put("family", candidate.candidate.family.name)
        obj.put("gatePassed", candidate.gatePassed)
        obj.put("gateReason", candidate.gateReason ?: JSONObject.NULL)
        obj.put("rttMedianMs", nullable(candidate.rttMedianMs))
        obj.put("jitterMs", nullable(candidate.jitterMs))
        obj.put("tlsMs", nullable(candidate.tlsMs))
        obj.put("throughputBps", nullable(candidate.throughputBps))
        obj.put("score", candidate.score ?: JSONObject.NULL)
        obj.put("rank", candidate.rank ?: JSONObject.NULL)
        obj.put("selected", candidate.selected)
        obj.put("measuredAt", candidate.measuredAt)

        val samples = JSONArray()
        for (sample in candidate.tcpSamples) {
            samples.put(
                JSONObject()
                    .put("success", sample.success)
                    .put("rttMs", nullable(sample.rttMs))
                    .put("error", sample.error ?: JSONObject.NULL),
            )
        }
        obj.put("tcpSamples", samples)

        candidate.tls?.let { tls ->
            obj.put(
                "tls",
                JSONObject()
                    .put("success", tls.success)
                    .put("handshakeMs", nullable(tls.handshakeMs))
                    .put("protocol", tls.protocol ?: JSONObject.NULL)
                    .put("error", tls.error ?: JSONObject.NULL),
            )
        }
        candidate.download?.let { download ->
            obj.put(
                "download",
                JSONObject()
                    .put("success", download.success)
                    .put("bytes", download.bytes)
                    .put("durationMs", nullable(download.durationMs))
                    .put("throughputBps", nullable(download.throughputBps))
                    .put("ttfbMs", nullable(download.ttfbMs))
                    .put("httpStatus", download.httpStatus ?: JSONObject.NULL)
                    .put("error", download.error ?: JSONObject.NULL),
            )
        }
        candidate.quic?.let { quic ->
            obj.put(
                "quic",
                JSONObject()
                    .put("reachable", quic.reachable)
                    .put("rttMs", nullable(quic.rttMs))
                    .put("error", quic.error ?: JSONObject.NULL),
            )
        }
        return obj
    }

    fun candidatesFromJson(text: String): List<ProbeResult> {
        return try {
            val array = JSONArray(text)
            (0 until array.length()).mapNotNull { index ->
                val obj = array.optJSONObject(index) ?: return@mapNotNull null
                parseCandidate(obj)
            }
        } catch (_: Exception) {
            emptyList()
        }
    }

    private fun parseCandidate(obj: JSONObject): ProbeResult? {
        return try {
            val ip = obj.optString("ip")
            if (ip.isBlank()) return null
            val family = runCatching {
                AddressFamily.valueOf(obj.optString("family", AddressFamily.IPV4.name))
            }.getOrDefault(AddressFamily.IPV4)

            val samplesArray = obj.optJSONArray("tcpSamples") ?: JSONArray()
            val samples = (0 until samplesArray.length()).mapNotNull { index ->
                val item = samplesArray.optJSONObject(index) ?: return@mapNotNull null
                TcpSample(
                    success = item.optBoolean("success"),
                    rttMs = item.optNullableDouble("rttMs"),
                    error = item.optNullableString("error"),
                )
            }

            val tls = obj.optJSONObject("tls")?.let { item ->
                TlsResult(
                    success = item.optBoolean("success"),
                    handshakeMs = item.optNullableDouble("handshakeMs"),
                    protocol = item.optNullableString("protocol"),
                    error = item.optNullableString("error"),
                )
            }

            val download = obj.optJSONObject("download")?.let { item ->
                DownloadResult(
                    success = item.optBoolean("success"),
                    bytes = item.optLong("bytes"),
                    durationMs = item.optNullableDouble("durationMs"),
                    throughputBps = item.optNullableDouble("throughputBps"),
                    ttfbMs = item.optNullableDouble("ttfbMs"),
                    httpStatus = if (item.has("httpStatus") && !item.isNull("httpStatus")) item.optInt("httpStatus") else null,
                    error = item.optNullableString("error"),
                )
            }

            val quic = obj.optJSONObject("quic")?.let { item ->
                QuicProbeResult(
                    reachable = item.optBoolean("reachable"),
                    rttMs = item.optNullableDouble("rttMs"),
                    error = item.optNullableString("error"),
                )
            }

            ProbeResult(
                candidate = Candidate(ip, family),
                tcpSamples = samples,
                tls = tls,
                download = download,
                gatePassed = obj.optBoolean("gatePassed"),
                gateReason = obj.optNullableString("gateReason"),
                rttMedianMs = obj.optNullableDouble("rttMedianMs"),
                jitterMs = obj.optNullableDouble("jitterMs"),
                tlsMs = obj.optNullableDouble("tlsMs"),
                throughputBps = obj.optNullableDouble("throughputBps"),
                quic = quic,
                score = if (obj.has("score") && !obj.isNull("score")) obj.optInt("score") else null,
                rank = if (obj.has("rank") && !obj.isNull("rank")) obj.optInt("rank") else null,
                selected = obj.optBoolean("selected"),
                measuredAt = obj.optLong("measuredAt"),
            )
        } catch (_: Exception) {
            null
        }
    }

    private fun nullable(value: Double?): Any {
        return if (value == null || value.isNaN() || value.isInfinite()) JSONObject.NULL else value
    }

    private fun JSONObject.optNullableDouble(key: String): Double? {
        if (!has(key) || isNull(key)) return null
        val value = optDouble(key, Double.NaN)
        return if (value.isNaN() || value.isInfinite()) null else value
    }

    private fun JSONObject.optNullableString(key: String): String? {
        if (!has(key) || isNull(key)) return null
        return optString(key).takeIf { it.isNotEmpty() && it != "null" }
    }
}
