package codec

func decodePercentInto(dst []byte, encodedValue string) int {
	encLen := len(encodedValue)
	decIndex := 0
	encIndex := 0

	for encIndex < encLen {
		if encodedValue[encIndex] == '%' && encIndex+2 < encLen {
			n1 := hexMap[encodedValue[encIndex+1]]
			n2 := hexMap[encodedValue[encIndex+2]]
			// Make sure they're hex characters
			if n1|n2 != '\xff' {
				b := n1<<4 | n2
				if !printableASCII[b] {
					return 0
				}

				if dst != nil {
					dst[decIndex] = b
				}
				encIndex += 3
				decIndex += 1
				continue
			}
		}

		if dst != nil {
			dst[decIndex] = encodedValue[encIndex]
		}
		encIndex += 1
		decIndex += 1
	}

	return decIndex
}
