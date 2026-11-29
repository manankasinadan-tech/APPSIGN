package com.hephaistos.appsign.core.apk

import java.io.BufferedOutputStream
import java.io.File
import java.io.FileOutputStream
import java.io.RandomAccessFile
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.file.Files
import java.nio.file.StandardCopyOption

data class ZipAlignmentProfile(
  val validZip: Boolean,
  val hasManifest: Boolean,
  val hasResourcesArsc: Boolean,
  val resourcesArscStored: Boolean,
  val resourcesArscAligned: Boolean,
  val storedSoCount: Int,
  val soAllAligned4k: Boolean,
  val soAllAligned16k: Boolean,
  val requiredSoAlignment: Int,
  val allStoredAligned: Boolean,
  val hasZip64: Boolean,
)

/**
 * Lossless pure-JVM APK ZIP alignment inspector and raw-byte aligner.
 *
 * Unlike `ZipOutputStream`-based rewriters, this implementation:
 * - Never decompresses or recompresses `DEFLATED` entries (copies raw compressed payloads verbatim).
 * - Leaves already-aligned APKs 100% unmodified via fast-path copy/pass-through.
 * - Detects and preserves 4 KB (4096) and 16 KB (16384) native `.so` page alignment as well as
 *   4-byte alignment for uncompressed `resources.arsc` and other `STORED` entries.
 */
object PureJvmZipAligner {
  private const val LFH_FIXED_SIZE = 30
  private const val LFH_SIGNATURE = 0x04034B50
  private const val CD_SIGNATURE = 0x02014B50
  private const val EOCD_SIGNATURE = 0x06054B50
  private const val STORED = 0
  private const val FLAG_DATA_DESCRIPTOR = 1 shl 3
  private const val ALIGN_4K = 4096
  private const val ALIGN_16K = 16384

  private data class CdEntryRecord(
    val versionMadeBy: Short,
    val versionNeeded: Short,
    val gpbf: Int,
    val method: Int,
    val dosTime: Short,
    val dosDate: Short,
    val crc: Int,
    val compressedSize: Long,
    val uncompressedSize: Long,
    val diskNumber: Short,
    val internalAttrs: Short,
    val externalAttrs: Int,
    val lfhOffset: Long,
    val nameBytes: ByteArray,
    val name: String,
    val cdExtra: ByteArray,
    val commentBytes: ByteArray,
  )

  private data class ParsedZipDirectory(
    val entries: List<CdEntryRecord>,
    val eocdComment: ByteArray,
    val hasZip64: Boolean,
  )

  fun inspectZipProfile(apkFile: File): ZipAlignmentProfile {
    val empty =
      ZipAlignmentProfile(
        validZip = false,
        hasManifest = false,
        hasResourcesArsc = false,
        resourcesArscStored = false,
        resourcesArscAligned = false,
        storedSoCount = 0,
        soAllAligned4k = false,
        soAllAligned16k = false,
        requiredSoAlignment = ALIGN_4K,
        allStoredAligned = false,
        hasZip64 = false,
      )
    return try {
      RandomAccessFile(apkFile, "r").use { raf ->
        val dir = readCentralDirectory(raf) ?: return empty
        var hasManifest = false
        var hasResourcesArsc = false
        var resourcesArscStored = false
        var resourcesArscAligned = false
        var storedSoCount = 0
        var soAligned4k = true
        var soAligned16k = true
        var nonSoStoredAligned4 = true

        for (entry in dir.entries) {
          if (entry.name == "AndroidManifest.xml") hasManifest = true
          if (entry.name == "resources.arsc") {
            hasResourcesArsc = true
            resourcesArscStored = entry.method == STORED
          }
          if (entry.method != STORED || entry.name.endsWith("/")) continue

          val dataStart = readLfhDataOffset(raf, entry.lfhOffset) ?: return empty
          val aligned4 = (dataStart % 4L) == 0L
          if (entry.name == "resources.arsc") {
            resourcesArscAligned = aligned4
          }
          if (entry.name.endsWith(".so", ignoreCase = true)) {
            storedSoCount++
            if ((dataStart % ALIGN_4K.toLong()) != 0L) soAligned4k = false
            if ((dataStart % ALIGN_16K.toLong()) != 0L) soAligned16k = false
          } else {
            if (!aligned4) nonSoStoredAligned4 = false
          }
        }

        val reqSoAlign = if (storedSoCount > 0 && soAligned16k) ALIGN_16K else ALIGN_4K
        val soOk = if (storedSoCount == 0) true else (if (reqSoAlign == ALIGN_16K) soAligned16k else soAligned4k)
        val allOk = nonSoStoredAligned4 && soOk

        ZipAlignmentProfile(
          validZip = true,
          hasManifest = hasManifest,
          hasResourcesArsc = hasResourcesArsc,
          resourcesArscStored = resourcesArscStored,
          resourcesArscAligned = resourcesArscAligned,
          storedSoCount = storedSoCount,
          soAllAligned4k = storedSoCount == 0 || soAligned4k,
          soAllAligned16k = storedSoCount == 0 || soAligned16k,
          requiredSoAlignment = reqSoAlign,
          allStoredAligned = allOk,
          hasZip64 = dir.hasZip64,
        )
      }
    } catch (_: Exception) {
      empty
    }
  }

  fun isAligned(apkFile: File, minSoAlignment: Int? = null): Boolean {
    val prof = inspectZipProfile(apkFile)
    if (!prof.validZip || !prof.allStoredAligned) return false
    if (minSoAlignment != null && prof.storedSoCount > 0) {
      return if (minSoAlignment >= ALIGN_16K) prof.soAllAligned16k else prof.soAllAligned4k
    }
    return true
  }

  fun align(inputApk: File, outputApk: File, minSoAlignment: Int? = null): Boolean {
    outputApk.parentFile?.mkdirs()
    val profile = inspectZipProfile(inputApk)
    if (!profile.validZip) return false

    val effectiveSoAlign = maxOf(minSoAlignment ?: ALIGN_4K, profile.requiredSoAlignment)
    if (profile.allStoredAligned && (profile.storedSoCount == 0 || effectiveSoAlign <= profile.requiredSoAlignment)) {
      Files.copy(inputApk.toPath(), outputApk.toPath(), StandardCopyOption.REPLACE_EXISTING)
      return true
    }
    if (profile.hasZip64) {
      Files.copy(inputApk.toPath(), outputApk.toPath(), StandardCopyOption.REPLACE_EXISTING)
      return isAligned(outputApk, effectiveSoAlign)
    }

    RandomAccessFile(inputApk, "r").use { raf ->
      val dir = readCentralDirectory(raf) ?: return false
      val cdRecords = mutableListOf<Pair<CdEntryRecord, Long>>()

      BufferedOutputStream(FileOutputStream(outputApk), 64 * 1024).use { out ->
        var currentOffset = 0L
        val copyBuf = ByteArray(32 * 1024)

        for (entry in dir.entries) {
          val lfhBuf = ByteArray(LFH_FIXED_SIZE)
          raf.seek(entry.lfhOffset)
          raf.readFully(lfhBuf)
          val lfh = ByteBuffer.wrap(lfhBuf).order(ByteOrder.LITTLE_ENDIAN)
          if (lfh.getInt(0) != LFH_SIGNATURE) {
            throw IllegalStateException("Corrupt LFH signature at ${entry.lfhOffset} in ${inputApk.name}")
          }
          val origNameLen = lfh.getShort(26).toInt() and 0xFFFF
          val origExtraLen = lfh.getShort(28).toInt() and 0xFFFF
          val origExtra =
            if (origExtraLen > 0) {
              ByteArray(origExtraLen).also {
                raf.seek(entry.lfhOffset + LFH_FIXED_SIZE + origNameLen)
                raf.readFully(it)
              }
            } else {
              ByteArray(0)
            }

          // Strip old zero-only alignment padding before computing minimal new padding
          val baseExtra =
            if (origExtra.isNotEmpty() && origExtra.all { it == 0.toByte() }) ByteArray(0) else origExtra

          val newExtra: ByteArray =
            if (entry.method == STORED && !entry.name.endsWith("/")) {
              val reqAlign = if (entry.name.endsWith(".so", ignoreCase = true)) effectiveSoAlign else 4
              val unpaddedEnd = currentOffset + LFH_FIXED_SIZE + entry.nameBytes.size + baseExtra.size
              val rem = (unpaddedEnd % reqAlign).toInt()
              val pad = if (rem == 0) 0 else reqAlign - rem
              if (pad == 0) baseExtra else ByteArray(baseExtra.size + pad).also {
                System.arraycopy(baseExtra, 0, it, 0, baseExtra.size)
              }
            } else {
              baseExtra
            }

          // Clear DATA_DESCRIPTOR bit because exact crc & compressedSize from CD are written directly in LFH
          val cleanGpbf = entry.gpbf and FLAG_DATA_DESCRIPTOR.inv()
          val outLfh = ByteBuffer.allocate(LFH_FIXED_SIZE).order(ByteOrder.LITTLE_ENDIAN)
          outLfh.putInt(LFH_SIGNATURE)
          outLfh.putShort(entry.versionNeeded)
          outLfh.putShort(cleanGpbf.toShort())
          outLfh.putShort(entry.method.toShort())
          outLfh.putShort(entry.dosTime)
          outLfh.putShort(entry.dosDate)
          outLfh.putInt(entry.crc)
          outLfh.putInt(entry.compressedSize.toInt())
          outLfh.putInt(entry.uncompressedSize.toInt())
          outLfh.putShort(entry.nameBytes.size.toShort())
          outLfh.putShort(newExtra.size.toShort())

          val newLfhOffset = currentOffset
          out.write(outLfh.array())
          out.write(entry.nameBytes)
          if (newExtra.isNotEmpty()) out.write(newExtra)

          // Copy raw payload (STORED or DEFLATED) byte-for-byte without recompression
          val payloadStart = entry.lfhOffset + LFH_FIXED_SIZE + origNameLen + origExtraLen
          raf.seek(payloadStart)
          var remaining = entry.compressedSize
          while (remaining > 0L) {
            val toRead = minOf(remaining, copyBuf.size.toLong()).toInt()
            val n = raf.read(copyBuf, 0, toRead)
            if (n <= 0) break
            out.write(copyBuf, 0, n)
            remaining -= n
          }

          currentOffset += LFH_FIXED_SIZE + entry.nameBytes.size + newExtra.size + entry.compressedSize
          cdRecords += (entry.copy(gpbf = cleanGpbf) to newLfhOffset)
        }

        val cdStartOffset = currentOffset
        var cdSize = 0L
        for ((entry, newLfhOffset) in cdRecords) {
          val cdBuf = ByteBuffer.allocate(46).order(ByteOrder.LITTLE_ENDIAN)
          cdBuf.putInt(CD_SIGNATURE)
          cdBuf.putShort(entry.versionMadeBy)
          cdBuf.putShort(entry.versionNeeded)
          cdBuf.putShort(entry.gpbf.toShort())
          cdBuf.putShort(entry.method.toShort())
          cdBuf.putShort(entry.dosTime)
          cdBuf.putShort(entry.dosDate)
          cdBuf.putInt(entry.crc)
          cdBuf.putInt(entry.compressedSize.toInt())
          cdBuf.putInt(entry.uncompressedSize.toInt())
          cdBuf.putShort(entry.nameBytes.size.toShort())
          cdBuf.putShort(entry.cdExtra.size.toShort())
          cdBuf.putShort(entry.commentBytes.size.toShort())
          cdBuf.putShort(entry.diskNumber)
          cdBuf.putShort(entry.internalAttrs)
          cdBuf.putInt(entry.externalAttrs)
          cdBuf.putInt(newLfhOffset.toInt())

          out.write(cdBuf.array())
          out.write(entry.nameBytes)
          if (entry.cdExtra.isNotEmpty()) out.write(entry.cdExtra)
          if (entry.commentBytes.isNotEmpty()) out.write(entry.commentBytes)
          cdSize += 46 + entry.nameBytes.size + entry.cdExtra.size + entry.commentBytes.size
        }

        val eocd = ByteBuffer.allocate(22).order(ByteOrder.LITTLE_ENDIAN)
        eocd.putInt(EOCD_SIGNATURE)
        eocd.putShort(0)
        eocd.putShort(0)
        eocd.putShort(cdRecords.size.toShort())
        eocd.putShort(cdRecords.size.toShort())
        eocd.putInt(cdSize.toInt())
        eocd.putInt(cdStartOffset.toInt())
        eocd.putShort(dir.eocdComment.size.toShort())
        out.write(eocd.array())
        if (dir.eocdComment.isNotEmpty()) out.write(dir.eocdComment)
      }
    }

    return isAligned(outputApk, effectiveSoAlign)
  }

  fun verifyZipParity(inputApk: File, outputApk: File): Pair<Boolean, String?> {
    val inProf = inspectZipProfile(inputApk)
    val outProf = inspectZipProfile(outputApk)
    if (!outProf.validZip) return false to "Archive ZIP finale invalide"
    if (inProf.hasManifest && !outProf.hasManifest) return false to "AndroidManifest.xml manquant après signature"
    if (inProf.hasResourcesArsc && inProf.resourcesArscStored) {
      if (!outProf.resourcesArscStored) return false to "resources.arsc compressé après signature"
      if (inProf.resourcesArscAligned && !outProf.resourcesArscAligned) {
        return false to "resources.arsc désaligné (4 octets requis)"
      }
    }
    if (inProf.storedSoCount > 0) {
      if (outProf.storedSoCount != inProf.storedSoCount) {
        return false to "Nombre de bibliothèques .so STORED modifié (${outProf.storedSoCount}/${inProf.storedSoCount})"
      }
      if (inProf.soAllAligned4k && !outProf.soAllAligned4k) {
        return false to "Alignement .so 4 Ko perdu après signature"
      }
    }
    return true to null
  }

  private fun readLfhDataOffset(raf: RandomAccessFile, lfhOffset: Long): Long? {
    if (lfhOffset < 0 || lfhOffset + LFH_FIXED_SIZE > raf.length()) return null
    val lfhBuf = ByteArray(LFH_FIXED_SIZE)
    raf.seek(lfhOffset)
    raf.readFully(lfhBuf)
    val lfh = ByteBuffer.wrap(lfhBuf).order(ByteOrder.LITTLE_ENDIAN)
    if (lfh.getInt(0) != LFH_SIGNATURE) return null
    val lfhNameLen = lfh.getShort(26).toInt() and 0xFFFF
    val lfhExtraLen = lfh.getShort(28).toInt() and 0xFFFF
    return lfhOffset + LFH_FIXED_SIZE + lfhNameLen + lfhExtraLen
  }

  private fun readCentralDirectory(raf: RandomAccessFile): ParsedZipDirectory? {
    val len = raf.length()
    if (len < 22) return null
    val searchStart = (len - 65557).coerceAtLeast(0L)
    val tailLen = (len - searchStart).toInt()
    val tail = ByteArray(tailLen)
    raf.seek(searchStart)
    raf.readFully(tail)

    var eocdPos = -1
    for (i in tailLen - 22 downTo 0) {
      if (
        tail[i] == 0x50.toByte() &&
          tail[i + 1] == 0x4B.toByte() &&
          tail[i + 2] == 0x05.toByte() &&
          tail[i + 3] == 0x06.toByte()
      ) {
        val candidateLen =
          ((tail[i + 20].toInt() and 0xFF) or ((tail[i + 21].toInt() and 0xFF) shl 8))
        if (i + 22 + candidateLen == tailLen) {
          eocdPos = i
          break
        }
      }
    }
    if (eocdPos < 0) return null
    val bb = ByteBuffer.wrap(tail, eocdPos, 22).slice().order(ByteOrder.LITTLE_ENDIAN)
    bb.position(12)
    val cdSize = bb.int.toLong() and 0xFFFFFFFFL
    val cdOffset = bb.int.toLong() and 0xFFFFFFFFL
    val commentLen = bb.short.toInt() and 0xFFFF
    if (cdOffset + cdSize > len || cdSize > Int.MAX_VALUE) return null
    val eocdComment =
      if (commentLen > 0 && eocdPos + 22 + commentLen <= tailLen) {
        tail.copyOfRange(eocdPos + 22, eocdPos + 22 + commentLen)
      } else {
        ByteArray(0)
      }

    val cdBytes = ByteArray(cdSize.toInt())
    raf.seek(cdOffset)
    raf.readFully(cdBytes)
    val cd = ByteBuffer.wrap(cdBytes).order(ByteOrder.LITTLE_ENDIAN)
    val entries = mutableListOf<CdEntryRecord>()
    var hasZip64 = cdSize == 0xFFFFFFFFL || cdOffset == 0xFFFFFFFFL

    while (cd.remaining() >= 46) {
      val sig = cd.int
      if (sig != CD_SIGNATURE) break
      val versionMadeBy = cd.short
      val versionNeeded = cd.short
      val gpbf = cd.short.toInt() and 0xFFFF
      val method = cd.short.toInt() and 0xFFFF
      val dosTime = cd.short
      val dosDate = cd.short
      val crc = cd.int
      val compSize = cd.int.toLong() and 0xFFFFFFFFL
      val uncompSize = cd.int.toLong() and 0xFFFFFFFFL
      val nameLen = cd.short.toInt() and 0xFFFF
      val extraLen = cd.short.toInt() and 0xFFFF
      val cmtLen = cd.short.toInt() and 0xFFFF
      val diskNumber = cd.short
      val internalAttrs = cd.short
      val externalAttrs = cd.int
      val lfhOffset = cd.int.toLong() and 0xFFFFFFFFL

      if (compSize == 0xFFFFFFFFL || uncompSize == 0xFFFFFFFFL || lfhOffset == 0xFFFFFFFFL) {
        hasZip64 = true
      }
      if (cd.remaining() < nameLen + extraLen + cmtLen) return null
      val nameBytes = ByteArray(nameLen).also { cd.get(it) }
      val cdExtra = ByteArray(extraLen).also { cd.get(it) }
      val cmtBytes = ByteArray(cmtLen).also { cd.get(it) }
      entries +=
        CdEntryRecord(
          versionMadeBy = versionMadeBy,
          versionNeeded = versionNeeded,
          gpbf = gpbf,
          method = method,
          dosTime = dosTime,
          dosDate = dosDate,
          crc = crc,
          compressedSize = compSize,
          uncompressedSize = uncompSize,
          diskNumber = diskNumber,
          internalAttrs = internalAttrs,
          externalAttrs = externalAttrs,
          lfhOffset = lfhOffset,
          nameBytes = nameBytes,
          name = nameBytes.toString(Charsets.UTF_8),
          cdExtra = cdExtra,
          commentBytes = cmtBytes,
        )
    }
    return ParsedZipDirectory(entries = entries, eocdComment = eocdComment, hasZip64 = hasZip64)
  }
}
