"""uimage.py UIMAGE OUT -- the kernel out of U-Boot's legacy image, as OpenWrt
publishes a router's: a 64-byte header, big-endian, then the data, plain or
LZMA's old format. qemu loads neither, so the board is given the kernel itself."""
import lzma
import struct
import sys

image = open(sys.argv[1], "rb").read()
magic, _, _, size = struct.unpack(">4I", image[:16])
compression = image[31]
if magic != 0x27051956:
	sys.exit("uimage: %s is not a U-Boot image" % sys.argv[1])
if compression not in (0, 3):
	sys.exit("uimage: %s is compressed by method %d, neither none nor LZMA" % (sys.argv[1], compression))
data = image[64:64 + size]
if len(data) != size:
	sys.exit("uimage: %s holds %d bytes of the %d its header names" % (sys.argv[1], len(data), size))
if compression == 3:
	data = lzma.LZMADecompressor(lzma.FORMAT_ALONE).decompress(data)
open(sys.argv[2], "wb").write(data)
