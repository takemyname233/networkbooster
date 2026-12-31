package com.siteaccelerator.engine

import com.siteaccelerator.engine.dns.DnsCodec
import com.siteaccelerator.engine.model.AddressFamily
import com.siteaccelerator.engine.model.Candidate
import com.siteaccelerator.engine.model.DownloadResult
import com.siteaccelerator.engine.model.MatchScope
import com.siteaccelerator.engine.model.ProbeResult
import com.siteaccelerator.engine.model.ScoreWeights
import com.siteaccelerator.engine.model.SiteRule
import com.siteaccelerator.engine.model.TlsResult
import com.siteaccelerator.engine.model.TcpSample
import com.siteaccelerator.engine.rule.DomainNormalizer
import com.siteaccelerator.engine.rule.RuleEngine
import com.siteaccelerator.engine.select.PreviousSelection
import com.siteaccelerator.engine.select.Scoring
import com.siteaccelerator.engine.select.SelectionEngine
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.xbill.DNS.DClass
import org.xbill.DNS.Flags
import org.xbill.DNS.Message
import org.xbill.DNS.Record
import org.xbill.DNS.Section
import org.xbill.DNS.Type
import java.net.InetAddress

class EngineTests {

    @Test
    fun normalizerHandlesUrlsAndPublicSuffix() {
        val a = DomainNormalizer.analyze("https://WWW.Example.com:8443/path?q=1")
        assertNotNull(a)
        assertEquals("www.example.com", a!!.host)
        assertEquals("example.com", a.registrableDomain)

        val b = DomainNormalizer.analyze("a.b.example.co.uk")
        assertNotNull(b)
        assertEquals("example.co.uk", b!!.registrableDomain)

        val c = DomainNormalizer.analyze("例子.测试")
        assertNotNull(c)
        assertTrue(c!!.host.startsWith("xn--"))

        assertNull(DomainNormalizer.analyze("127.0.0.1"))
        assertNull(DomainNormalizer.analyze("ftp://example.com"))
        assertNull(DomainNormalizer.analyze("localhost"))
        assertNull(DomainNormalizer.analyze("co.uk"))
    }

    @Test
    fun ruleEnginePriorityAndBypass() {
        val rule = SiteRule(
            id = 1,
            input = "https://www.example.com/",
            host = "www.example.com",
            baseDomain = "example.com",
            scope = MatchScope.REGISTRABLE_DOMAIN,
        )
        val engine = RuleEngine(rulesProvider = { listOf(rule) }, globalEnabled = { true })

        assertEquals("SPECIFIED", engine.evaluate("api.example.com", true).path.name)
        assertEquals("GLOBAL", engine.evaluate("other.org", true).path.name)
        assertEquals("PASS_THROUGH", engine.evaluate("other.org", false).path.name)
        assertEquals("PASS_THROUGH", engine.evaluate("connectivitycheck.gstatic.com", true).path.name)

        val globalOff = RuleEngine(rulesProvider = { listOf(rule) }, globalEnabled = { false })
        assertEquals("PASS_THROUGH", globalOff.evaluate("other.org", true).path.name)
        assertEquals("SPECIFIED", globalOff.evaluate("example.com", true).path.name)
    }

    @Test
    fun scoringAndHysteresis() {
        val weights = ScoreWeights(0.35, 0.15, 0.20, 0.30)
        fun probe(ip: String, rtt: Double, jitter: Double, tls: Double, tp: Double) = ProbeResult(
            candidate = Candidate(ip, AddressFamily.IPV4),
            tcpSamples = listOf(TcpSample(true, rtt)),
            tls = TlsResult(true, tls),
            download = DownloadResult(true, 1024, 10.0, tp),
            gatePassed = true,
            rttMedianMs = rtt,
            jitterMs = jitter,
            tlsMs = tls,
            throughputBps = tp,
            measuredAt = 1000,
        )

        val results = listOf(
            probe("1.1.1.1", 100.0, 10.0, 200.0, 1_000_000.0),
            probe("2.2.2.2", 20.0, 2.0, 40.0, 5_000_000.0),
            ProbeResult(
                candidate = Candidate("3.3.3.3", AddressFamily.IPV4),
                tcpSamples = emptyList(),
                tls = null,
                gatePassed = false,
                gateReason = "TCP 连接失败",
                measuredAt = 1000,
            ),
        )
        val ranked = Scoring.scoreAndRank(results, weights)
        assertEquals("2.2.2.2", ranked.first().candidate.ip)
        assertNull(ranked.first { it.candidate.ip == "3.3.3.3" }.score)

        val engine = SelectionEngine(lockMs = 300_000, switchMargin = 0.15)
        val first = engine.decide(ranked, null, nowMs = 1000)
        assertEquals("2.2.2.2", first.selectedIp)
        assertTrue(first.switched)

        // 当前项仍为最优时保持
        val keep = engine.decide(ranked, PreviousSelection("2.2.2.2", switchedAt = 1000), nowMs = 2000)
        assertEquals("2.2.2.2", keep.selectedIp)
        assertTrue(!keep.switched)

        // 当前项失效则立即切换到剩余可用候选
        val invalid = ranked.map {
            if (it.candidate.ip == "2.2.2.2") it.copy(gatePassed = false) else it
        }
        val switched = engine.decide(invalid, PreviousSelection("2.2.2.2", switchedAt = 1000), nowMs = 2000)
        assertEquals("1.1.1.1", switched.selectedIp)
    }

    @Test
    fun dnsResponseBuildAndParse() {
        val queryMessage = Message.newQuery(Record.newRecord(org.xbill.DNS.Name.fromString("example.com."), Type.A, DClass.IN))
        val query = DnsCodec.parseQuery(queryMessage.toWire())
        assertNotNull(query)
        assertEquals("example.com", query!!.qname)
        assertEquals(AddressFamily.IPV4, query.family)

        val wire = DnsCodec.buildAddressResponse(query, listOf("93.184.216.34", "93.184.216.35"), AddressFamily.IPV4, 60)
        val parsedResponse = Message(wire)
        assertTrue(parsedResponse.header.getFlag(Flags.QR.toInt()))
        assertTrue(parsedResponse.header.getFlag(Flags.RA.toInt()))
        assertEquals("example.com", parsedResponse.getQuestion().name.toString(true))
        val answer = DnsCodec.parseAddressAnswer(wire, AddressFamily.IPV4)
        assertNotNull(answer)
        assertEquals(0, answer!!.rcode)
        assertEquals(listOf("93.184.216.34", "93.184.216.35"), answer.ips)
        assertEquals(60, answer.minTtlSec)
    }

    @Test
    fun ipFilterExcludesPrivate() {
        val filtered = com.siteaccelerator.engine.util.IpFilters.filterPublicAddresses(
            listOf("10.0.0.1", "192.168.1.1", "100.64.1.1", "8.8.8.8", "1.1.1.1"),
            AddressFamily.IPV4,
        )
        assertEquals(listOf("8.8.8.8", "1.1.1.1"), filtered)
    }
}
