package mobile

// appendBatch packs the packets bufs[i][offset:] for a PacketBatchSink:
// each one preceded by its length as two bytes, big-endian.
func appendBatch(b []byte, bufs [][]byte, offset int) []byte {
	for _, p := range bufs {
		p = p[offset:]
		b = append(b, byte(len(p)>>8), byte(len(p)))
		b = append(b, p...)
	}
	return b
}
