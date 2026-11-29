package com.hephaistos.appsign.core.ossign

import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.zip.ZipFile

data class BinaryManifestMetadata(
  val packageName: String? = null,
  val sharedUserId: String? = null,
  val coreApp: Boolean = false,
  val declaredSignaturePermissions: List<String> = emptyList(),
  val requestedPermissions: List<String> = emptyList(),
  val overlayTargetPackage: String? = null,
)

/**
 * Pure-JVM binary AndroidManifest.xml (AXML) parser for extracting manifest trust-graph attributes
 * (`package`, `android:sharedUserId`, `coreApp`, signature-level `<permission>`, `<uses-permission>`,
 * and `<overlay android:targetPackage>`) without Android framework dependencies.
 */
object BinaryManifestInspector {

  private const val RES_XML_TYPE = 0x0003
  private const val RES_STRING_POOL_TYPE = 0x0001
  private const val RES_XML_START_ELEMENT_TYPE = 0x0102
  private const val UTF8_FLAG = 1 shl 8
  private const val TYPE_STRING = 0x03
  private const val TYPE_INT_DEC = 0x10
  private const val TYPE_INT_HEX = 0x11
  private const val TYPE_INT_BOOLEAN = 0x12

  fun inspectApkManifest(apkFile: File): BinaryManifestMetadata {
    return runCatching {
      ZipFile(apkFile).use { zip ->
        val entry = zip.getEntry("AndroidManifest.xml") ?: return@runCatching BinaryManifestMetadata()
        val bytes = zip.getInputStream(entry).use { it.readBytes() }
        parseBinaryManifest(bytes)
      }
    }.getOrDefault(BinaryManifestMetadata())
  }

  fun parseBinaryManifest(bytes: ByteArray): BinaryManifestMetadata {
    if (bytes.size < 8) return BinaryManifestMetadata()
    val buf = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
    val rootType = buf.getShort(0).toInt() and 0xFFFF
    if (rootType != RES_XML_TYPE) return BinaryManifestMetadata()

    val rootHeaderSize = buf.getShort(2).toInt() and 0xFFFF
    var pos = rootHeaderSize.coerceAtLeast(8)
    var strings: List<String> = emptyList()

    var pkg: String? = null
    var sharedUid: String? = null
    var isCoreApp = false
    var overlayTarget: String? = null
    val declaredSigPerms = linkedSetOf<String>()
    val requestedPerms = linkedSetOf<String>()

    while (pos + 8 <= bytes.size) {
      val chunkType = buf.getShort(pos).toInt() and 0xFFFF
      val chunkHeaderSize = buf.getShort(pos + 2).toInt() and 0xFFFF
      val chunkSize = buf.getInt(pos + 4)
      if (chunkSize < 8 || pos + chunkSize > bytes.size) break

      when (chunkType) {
        RES_STRING_POOL_TYPE -> {
          strings = parseStringPool(bytes, pos, chunkHeaderSize, chunkSize)
        }
        RES_XML_START_ELEMENT_TYPE -> {
          if (pos + 36 <= pos + chunkSize) {
            val nameIdx = buf.getInt(pos + 20)
            val elemName = strings.getOrNull(nameIdx)
            val attrStart = buf.getShort(pos + 24).toInt() and 0xFFFF
            val attrSize = buf.getShort(pos + 26).toInt() and 0xFFFF
            val attrCount = buf.getShort(pos + 28).toInt() and 0xFFFF
            val attrsBase = pos + 16 + attrStart

            if (attrSize >= 20) {
              when (elemName) {
                "manifest" -> {
                  for (i in 0 until attrCount) {
                    val aOff = attrsBase + i * attrSize
                    if (aOff + 20 > pos + chunkSize) break
                    val attrName = strings.getOrNull(buf.getInt(aOff + 4)) ?: continue
                    val rawValueIdx = buf.getInt(aOff + 8)
                    val valueType = buf.get(aOff + 15).toInt() and 0xFF
                    val valueData = buf.getInt(aOff + 16)
                    val strVal = resolveStringAttr(strings, rawValueIdx, valueType, valueData)

                    when (attrName) {
                      "package" -> if (!strVal.isNullOrBlank()) pkg = strVal
                      "sharedUserId" -> if (!strVal.isNullOrBlank()) sharedUid = strVal
                      "coreApp" -> {
                        isCoreApp =
                          when {
                            valueType == TYPE_INT_BOOLEAN -> valueData != 0
                            strVal != null -> strVal.equals("true", ignoreCase = true)
                            else -> false
                          }
                      }
                    }
                  }
                }
                "permission" -> {
                  var permName: String? = null
                  var isSignatureLevel = false
                  for (i in 0 until attrCount) {
                    val aOff = attrsBase + i * attrSize
                    if (aOff + 20 > pos + chunkSize) break
                    val attrName = strings.getOrNull(buf.getInt(aOff + 4)) ?: continue
                    val rawValueIdx = buf.getInt(aOff + 8)
                    val valueType = buf.get(aOff + 15).toInt() and 0xFF
                    val valueData = buf.getInt(aOff + 16)
                    val strVal = resolveStringAttr(strings, rawValueIdx, valueType, valueData)

                    when (attrName) {
                      "name" -> if (!strVal.isNullOrBlank()) permName = strVal
                      "protectionLevel" -> {
                        isSignatureLevel =
                          when {
                            valueType == TYPE_INT_DEC || valueType == TYPE_INT_HEX -> {
                              val base = valueData and 0x0F
                              base == 2 || base == 3
                            }
                            strVal != null -> strVal.contains("signature", ignoreCase = true)
                            else -> false
                          }
                      }
                    }
                  }
                  if (!permName.isNullOrBlank() && isSignatureLevel) {
                    declaredSigPerms += permName
                  }
                }
                "uses-permission", "uses-permission-sdk-23" -> {
                  for (i in 0 until attrCount) {
                    val aOff = attrsBase + i * attrSize
                    if (aOff + 20 > pos + chunkSize) break
                    val attrName = strings.getOrNull(buf.getInt(aOff + 4)) ?: continue
                    if (attrName != "name") continue
                    val rawValueIdx = buf.getInt(aOff + 8)
                    val valueType = buf.get(aOff + 15).toInt() and 0xFF
                    val valueData = buf.getInt(aOff + 16)
                    val strVal = resolveStringAttr(strings, rawValueIdx, valueType, valueData)
                    if (!strVal.isNullOrBlank()) {
                      requestedPerms += strVal
                    }
                  }
                }
                "overlay" -> {
                  for (i in 0 until attrCount) {
                    val aOff = attrsBase + i * attrSize
                    if (aOff + 20 > pos + chunkSize) break
                    val attrName = strings.getOrNull(buf.getInt(aOff + 4)) ?: continue
                    if (attrName != "targetPackage") continue
                    val rawValueIdx = buf.getInt(aOff + 8)
                    val valueType = buf.get(aOff + 15).toInt() and 0xFF
                    val valueData = buf.getInt(aOff + 16)
                    val strVal = resolveStringAttr(strings, rawValueIdx, valueType, valueData)
                    if (!strVal.isNullOrBlank()) {
                      overlayTarget = strVal
                    }
                  }
                }
              }
            }
          }
        }
      }
      pos += chunkSize
    }

    return BinaryManifestMetadata(
      packageName = pkg,
      sharedUserId = sharedUid,
      coreApp = isCoreApp,
      declaredSignaturePermissions = declaredSigPerms.toList(),
      requestedPermissions = requestedPerms.toList(),
      overlayTargetPackage = overlayTarget,
    )
  }

  private fun resolveStringAttr(
    strings: List<String>,
    rawValueIdx: Int,
    valueType: Int,
    valueData: Int,
  ): String? {
    return when {
      rawValueIdx in strings.indices -> strings[rawValueIdx]
      valueType == TYPE_STRING && valueData in strings.indices -> strings[valueData]
      else -> null
    }
  }

  private fun parseStringPool(
    bytes: ByteArray,
    chunkStart: Int,
    headerSize: Int,
    chunkSize: Int,
  ): List<String> {
    if (chunkStart + 28 > bytes.size) return emptyList()
    val buf = ByteBuffer.wrap(bytes).order(ByteOrder.LITTLE_ENDIAN)
    val stringCount = buf.getInt(chunkStart + 8)
    val flags = buf.getInt(chunkStart + 16)
    val stringsStart = buf.getInt(chunkStart + 20)
    if (stringCount <= 0 || stringCount > 100_000) return emptyList()

    val isUtf8 = (flags and UTF8_FLAG) != 0
    val offsetsBase = chunkStart + headerSize
    val dataBase = chunkStart + stringsStart
    val chunkEnd = chunkStart + chunkSize

    val out = ArrayList<String>(stringCount)
    for (i in 0 until stringCount) {
      val offPos = offsetsBase + i * 4
      if (offPos + 4 > chunkEnd) break
      val strRel = buf.getInt(offPos)
      val strAbs = dataBase + strRel
      if (strAbs < dataBase || strAbs >= chunkEnd) {
        out += ""
        continue
      }
      out += if (isUtf8) readUtf8String(bytes, strAbs, chunkEnd) else readUtf16String(buf, strAbs, chunkEnd)
    }
    return out
  }

  private fun readUtf8String(bytes: ByteArray, offset: Int, limit: Int): String {
    var p = offset
    if (p < limit && (bytes[p].toInt() and 0x80) != 0) p += 2 else p += 1
    if (p >= limit) return ""
    val byteLen: Int
    if ((bytes[p].toInt() and 0x80) != 0) {
      if (p + 1 >= limit) return ""
      byteLen = ((bytes[p].toInt() and 0x7F) shl 8) or (bytes[p + 1].toInt() and 0xFF)
      p += 2
    } else {
      byteLen = bytes[p].toInt() and 0x7F
      p += 1
    }
    val safeLen = byteLen.coerceAtMost((limit - p).coerceAtLeast(0))
    return String(bytes, p, safeLen, Charsets.UTF_8)
  }

  private fun readUtf16String(buf: ByteBuffer, offset: Int, limit: Int): String {
    if (offset + 2 > limit) return ""
    var p = offset
    val first = buf.getShort(p).toInt() and 0xFFFF
    p += 2
    val charLen =
      if ((first and 0x8000) != 0) {
        if (p + 2 > limit) return ""
        val low = buf.getShort(p).toInt() and 0xFFFF
        p += 2
        ((first and 0x7FFF) shl 16) or low
      } else {
        first
      }
    val maxChars = ((limit - p) / 2).coerceAtLeast(0)
    val safeChars = charLen.coerceAtMost(maxChars)
    val chars = CharArray(safeChars)
    for (i in 0 until safeChars) {
      chars[i] = (buf.getShort(p + i * 2).toInt() and 0xFFFF).toChar()
    }
    return String(chars)
  }
}
