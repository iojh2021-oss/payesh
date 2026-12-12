package app.payesh

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class PktTest {
    private val cli = byteArrayOf(10, 0, 0, 2)
    private val rem = byteArrayOf(93.toByte(), 184.toByte(), 216.toByte(), 34)

    /** One's complement sum of 16-bit words; a packet with a correct checksum sums to 0xFFFF. */
    private fun fold(b: ByteArray, off: Int, len: Int, init: Long = 0): Int {
        var s = init
        var i = off
        while (i + 1 < off + len) { s += Pkt.u16(b, i); i += 2 }
        if (i < off + len) s += (b[i].toInt() and 0xff) shl 8
        while ((s shr 16) != 0L) s = (s and 0xffff) + (s shr 16)
        return s.toInt()
    }

    private fun pseudo(src: ByteArray, dst: ByteArray, proto: Int, len: Int): Long =
        (Pkt.u16(src, 0) + Pkt.u16(src, 2) + Pkt.u16(dst, 0) + Pkt.u16(dst, 2) + proto + len).toLong()

    @Test fun ipToString() = assertEquals("147.10.0.255", Pkt.ip(byteArrayOf(147.toByte(), 10, 0, 255.toByte())))

    @Test fun tcpPacketChecksumsAreValid() {
        val data = ByteArray(1000) { (it * 7).toByte() }
        for (flags in listOf(Pkt.SYN or Pkt.ACK, Pkt.PSH or Pkt.ACK, Pkt.FIN or Pkt.ACK)) {
            val p = Pkt.tcp(rem, cli, 443, 50000, 1234L, 99L, flags, 65535, data, 0, if (flags and Pkt.SYN != 0) 0 else data.size)
            assertEquals(0x45, p[0].toInt())
            assertEquals(p.size, Pkt.u16(p, 2))
            assertEquals(0xffff, fold(p, 0, 20))                                  // IP header
            assertEquals(0xffff, fold(p, 20, p.size - 20, pseudo(rem, cli, 6, p.size - 20)))  // TCP segment
        }
    }

    @Test fun udpPacketChecksumIsValid() {
        val data = ByteArray(33) { (it + 1).toByte() }
        val p = Pkt.udp(rem, cli, 53, 40000, data, data.size)
        assertEquals(0xffff, fold(p, 0, 20))
        assertEquals(0xffff, fold(p, 20, p.size - 20, pseudo(rem, cli, 17, p.size - 20)))
        assertEquals(data.size + 8, Pkt.u16(p, 24))
    }

    @Test fun u32AndPut32RoundTrip() {
        val b = ByteArray(4)
        for (v in listOf(0L, 1L, 0x7fffffffL, 0x80000000L, 0xffffffffL)) { Pkt.put32(b, 0, v); assertEquals(v, Pkt.u32(b, 0)) }
    }
}
