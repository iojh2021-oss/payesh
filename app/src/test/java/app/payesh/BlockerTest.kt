package app.payesh

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class BlockerTest {
    private fun query(name: String, qtype: Int = 1, flags: Int = 0x0100): ByteArray {
        val o = java.io.ByteArrayOutputStream()
        o.write(byteArrayOf(0x12, 0x34, (flags shr 8).toByte(), flags.toByte(), 0, 1, 0, 0, 0, 0, 0, 0))
        for (l in name.split('.')) { o.write(l.length); o.write(l.toByteArray(Charsets.US_ASCII)) }
        o.write(0); o.write(byteArrayOf(0, qtype.toByte(), 0, 1))
        return o.toByteArray()
    }

    @Test fun nxdomainKeepsIdAndQuestion() {
        val q = query("evil.example.com")
        val r = Blocker.nxdomain(q)
        assertNotNull(r)
        r!!
        assertEquals(q.size, r.size)
        assertEquals(0x12, r[0].toInt()); assertEquals(0x34, r[1].toInt())
        assertTrue((r[2].toInt() and 0x80) != 0)           // QR
        assertEquals(3, r[3].toInt() and 0x0f)              // NXDOMAIN
        assertEquals(1, Pkt.u16(r, 4))                      // QDCOUNT
        assertEquals(0, Pkt.u16(r, 6)); assertEquals(0, Pkt.u16(r, 8)); assertEquals(0, Pkt.u16(r, 10))
        assertEquals("evil.example.com", Sniff.dnsQuery(q))
    }

    @Test fun nxdomainDropsTrailingRecordsOfTheQuery() {
        val q = query("a.b") + ByteArray(11) { 9 } // e.g. an EDNS record appended after the question
        assertEquals(query("a.b").size, Blocker.nxdomain(q)!!.size)
    }

    @Test fun nxdomainRejectsWhatIsNotASimpleQuery() {
        assertNull(Blocker.nxdomain(ByteArray(5)))
        assertNull(Blocker.nxdomain(query("a.com", flags = 0x8180)))          // already a response
        assertNull(Blocker.nxdomain(query("a.com", flags = 0x2800)))          // opcode != QUERY
        val twoQuestions = query("a.com").also { it[5] = 2 }
        assertNull(Blocker.nxdomain(twoQuestions))
        val pointer = query("a.com").also { it[12] = 0xC0.toByte() }
        assertNull(Blocker.nxdomain(pointer))
        assertNull(Blocker.nxdomain(query("a.com").copyOf(14)))              // truncated
    }

    @Test fun domainListMatchesParentDomainsOnly() {
        val db = AvDb(1, "", emptyMap(), emptyMap(), emptyMap(), emptyList(), domains = mapOf("evil.com" to "FamilyX"))
        assertEquals("FamilyX", db.domainHit("evil.com"))
        assertEquals("FamilyX", db.domainHit("c2.sub.EVIL.com."))
        assertNull(db.domainHit("notevil.com"))
        assertNull(db.domainHit("evil.com.example.org"))
        assertNull(db.domainHit("com"))
    }

    @Test fun parsersSurviveRandomBytes() {
        val rnd = java.util.Random(42)
        repeat(3000) {
            val b = ByteArray(rnd.nextInt(300)).also { rnd.nextBytes(it) }
            try { Sniff.dnsQuery(b); Sniff.sni(b); Sniff.http(b); Blocker.nxdomain(b) } catch (e: Exception) { throw AssertionError("parser threw on random input", e) }
        }
    }
}
