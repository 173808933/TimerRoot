package com.kpgc.timerroot.ota

import java.io.ByteArrayInputStream
import java.io.File
import java.io.IOException
import java.io.RandomAccessFile
import java.util.concurrent.Callable
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicLong
import java.util.Locale
import java.util.function.Consumer
import kotlin.math.min
import org.apache.commons.compress.compressors.bzip2.BZip2CompressorInputStream

/**
 * 从 OTA 链接里只把 boot 分区拉下来，产出可以直接喂给 [Deriver] 的 boot.img。
 *
 * 支持两种链接：
 *   - 直接指向 payload.bin（AB OTA 里那个文件）
 *   - 指向完整 OTA zip（payload.bin 以 Stored 方式放在里面）
 *
 * 全程只用 HTTP Range：先把 24 字节 header 和 manifest 读下来，算出 boot 在
 * data blob 里的偏移，然后只下载 boot 的那几个 block（通常几十 MB），
 * 不会整包下载几个 GB。
 *
 * 移植自 GhostLock 的 OtaPayloadExtractor，做了三处简化：
 *   - 去掉了协程（调用方本来就在后台线程，阻塞即可）
 *   - 只取 boot，不再顺带 xbl_config（推导只需要内核）
 *   - REPLACE_BZ 用 commons-compress 解（app/libs 里那个 jar，1.1 MB）
 */
object OtaBoot {

    private const val END_BYTES_SIZE = 65536
    private const val LOCAL_HEADER_PROBE_SIZE = 256
    /** update_engine 把数据切成 2 MB 左右的 op，超过这个数说明解析错了。 */
    private const val MAX_OP_BYTES = 64L * 1024 * 1024
    /** 小批量并行拉 Range；实际写入仍按 OTA manifest 次序，保持 extent 覆盖语义。 */
    private const val MAX_PARALLEL_RANGES = 4
    /** 限制一批下载结果同时驻留内存；单个 op 仍受 MAX_OP_BYTES 上限约束。 */
    private const val MAX_PARALLEL_RANGE_BYTES = 16L * 1024 * 1024

    /**
     * @return 成功返回 ""，失败返回 "ERR: 原因"
     */
    @JvmStatic
    fun fetchBoot(url: String, outFile: File, log: Consumer<String>): String {
        return try {
            val reader = HttpRangeReader()
            val fileLength = reader.fileLength(url)
                ?: return "ERR: 连不上目标地址，或服务器不支持 Range（拿不到文件长度）"
            if (fileLength <= 0) {
                return "ERR: 远端文件长度为 0"
            }
            log.accept("远端文件 " + formatSize(fileLength) + "，正在定位 payload…")

            val payloadStart = locatePayloadStart(reader, url, fileLength, log)
            val headerBytes = reader.read(url, payloadStart, PayloadBinUtils.HEADER_SIZE)
                ?: return "ERR: 读不到 payload header"
            val header = PayloadBinUtils.parseHeader(headerBytes)
                ?: return "ERR: payload header 无效（没有 CrAU 魔数）"

            val manifestBytes = reader.read(
                url, payloadStart + PayloadBinUtils.HEADER_SIZE, header.manifestSize.toInt()
            ) ?: return "ERR: 读不到 payload manifest"

            val partitions = PayloadBinUtils.listPartitions(manifestBytes)
            if ("boot" !in partitions) {
                return "ERR: 这个 payload 里没有 boot 分区（有：${partitions.joinToString()}）"
            }
            val ops = PayloadBinUtils.partitionOperations(manifestBytes, "boot")
            if (ops.isEmpty()) {
                return "ERR: boot 分区在 payload 里没有任何操作"
            }

            val blockSize = PayloadBinUtils.blockSize(manifestBytes)
            val dataBase = payloadStart + PayloadBinUtils.HEADER_SIZE +
                    header.manifestSize + header.signatureSize
            if (ops.any { it.type !in setOf(
                    PayloadBinUtils.OP_ZERO, PayloadBinUtils.OP_DISCARD,
                    PayloadBinUtils.OP_REPLACE, PayloadBinUtils.OP_REPLACE_XZ,
                    PayloadBinUtils.OP_REPLACE_BZ
                ) }) {
                val type = ops.first { it.type !in setOf(
                    PayloadBinUtils.OP_ZERO, PayloadBinUtils.OP_DISCARD,
                    PayloadBinUtils.OP_REPLACE, PayloadBinUtils.OP_REPLACE_XZ,
                    PayloadBinUtils.OP_REPLACE_BZ
                ) }.type
                return "ERR: 不支持的 payload 操作类型 $type"
            }
            if (ops.any { it.type in setOf(
                    PayloadBinUtils.OP_REPLACE, PayloadBinUtils.OP_REPLACE_XZ,
                    PayloadBinUtils.OP_REPLACE_BZ
                ) && it.dataLength > MAX_OP_BYTES }) {
                return "ERR: boot op 长度超过 ${formatSize(MAX_OP_BYTES)}，疑似 manifest 解析错位"
            }
            val totalBytes = ops.sumOf {
                if (it.type in setOf(
                        PayloadBinUtils.OP_REPLACE, PayloadBinUtils.OP_REPLACE_XZ,
                        PayloadBinUtils.OP_REPLACE_BZ
                    )) it.dataLength else 0L
            }
            log.accept(
                "boot 共 " + ops.size + " 个 op / " + formatSize(totalBytes) +
                        " 实际 Range 数据，最多并发 " + MAX_PARALLEL_RANGES + " 路，blockSize=" + blockSize
            )

            val maxEnd = ops.flatMap { it.destExtents }
                .maxOfOrNull { (it.startBlock + it.numBlocks) * blockSize }
                ?: return "ERR: boot 分区长度为 0"

            val downloadedBytes = AtomicLong(0L)
            val lastProgressLog = AtomicLong(0L)
            val progressLock = Any()
            fun reportProgress(force: Boolean = false) {
                val now = System.nanoTime() / 1_000_000L
                synchronized(progressLock) {
                    val done = downloadedBytes.get().coerceAtMost(totalBytes)
                    val previous = lastProgressLog.get()
                    if (force || now - previous >= 1000L || done == totalBytes) {
                        lastProgressLog.set(now)
                        log.accept("[ota-progress] $done/$totalBytes")
                    }
                }
            }
            reportProgress(force = true)
            if (outFile.exists() && !outFile.delete()) {
                return "ERR: 删不掉旧文件 " + outFile.absolutePath
            }

            val executor = Executors.newFixedThreadPool(MAX_PARALLEL_RANGES)
            try {
                RandomAccessFile(outFile, "rw").use { raf ->
                    raf.setLength(maxEnd)
                    for (batch in rangeBatches(ops)) {
                        // 并行的只有 HTTP Range 读取；Future 按 batch 原始顺序消费并写盘，
                        // 这样即使 extent 重叠也与 update_engine manifest 顺序一致。
                        val futures = batch.map { op ->
                            executor.submit(Callable {
                                if (op.type == PayloadBinUtils.OP_ZERO
                                    || op.type == PayloadBinUtils.OP_DISCARD
                                ) {
                                    ByteArray(0)
                                } else {
                                    reader.readWithProgress(
                                        url, dataBase + op.dataOffset, op.dataLength.toInt()
                                    ) { count ->
                                        downloadedBytes.addAndGet(count.toLong())
                                        reportProgress()
                                    }
                                }
                            })
                        }
                        for (index in batch.indices) {
                            val op = batch[index]
                            val data = futures[index].get()
                                ?: return "ERR: 下载 payload op 失败（index=$index, type=${op.type}, " +
                                        "offset=${op.dataOffset}, length=${op.dataLength}）"
                            when (op.type) {
                                PayloadBinUtils.OP_ZERO, PayloadBinUtils.OP_DISCARD -> {
                                    // setLength 已经把这些 extent 填 0。
                                }
                                PayloadBinUtils.OP_REPLACE -> {
                                    writeExtents(raf, data, op.destExtents, blockSize)
                                }
                                PayloadBinUtils.OP_REPLACE_XZ -> {
                                    val rawSize = op.destExtents.sumOf { it.numBlocks } * blockSize
                                    val plain = XzDecoder.decode(data, rawSize.toInt())
                                    writeExtents(raf, plain, op.destExtents, blockSize)
                                }
                                PayloadBinUtils.OP_REPLACE_BZ -> {
                                    val plain = BZip2CompressorInputStream(
                                        ByteArrayInputStream(data)
                                    ).use { it.readBytes() }
                                    writeExtents(raf, plain, op.destExtents, blockSize)
                                }
                            }
                        }
                    }
                }
            } finally {
                executor.shutdownNow()
            }
            reportProgress(force = true)
            if (!outFile.isFile || outFile.length() == 0L) {
                return "ERR: 写出后文件为空"
            }
            log.accept("boot.img 已就位：" + formatSize(outFile.length()))
            ""
        } catch (e: Throwable) {
            "ERR: " + (e.message ?: e.toString())
        }
    }

    private fun rangeBatches(ops: List<PayloadBinUtils.PayloadOperation>): List<List<PayloadBinUtils.PayloadOperation>> {
        val batches = ArrayList<List<PayloadBinUtils.PayloadOperation>>()
        var batch = ArrayList<PayloadBinUtils.PayloadOperation>()
        var batchBytes = 0L
        for (op in ops) {
            val hasRangeData = op.type == PayloadBinUtils.OP_REPLACE
                    || op.type == PayloadBinUtils.OP_REPLACE_XZ
                    || op.type == PayloadBinUtils.OP_REPLACE_BZ
            val bytes = if (hasRangeData) op.dataLength else 0L
            if (batch.isNotEmpty() && (batch.size >= MAX_PARALLEL_RANGES
                        || batchBytes + bytes > MAX_PARALLEL_RANGE_BYTES)) {
                batches.add(batch)
                batch = ArrayList()
                batchBytes = 0L
            }
            batch.add(op)
            batchBytes += bytes
        }
        if (batch.isNotEmpty()) {
            batches.add(batch)
        }
        return batches
    }

    private fun locatePayloadStart(
        reader: HttpRangeReader, url: String, fileLength: Long, log: Consumer<String>
    ): Long {
        // 1) 直接就是 payload.bin？
        val head = reader.read(url, 0L, 4)
        if (head != null && head.size >= 4 &&
            head.contentEquals(PayloadBinUtils.PAYLOAD_MAGIC)
        ) {
            log.accept("检测到直链 payload.bin")
            return 0L
        }

        // 2) 当成 zip，从尾部找中央目录
        val tailSize = min(fileLength, END_BYTES_SIZE.toLong()).toInt()
        val tail = reader.read(url, fileLength - tailSize, tailSize)
            ?: throw IOException("读不到文件尾部（zip 中央目录）")

        val cd = ZipFileUtils.locateCentralDirectory(tail, fileLength)
        if (cd.offset < 0 || cd.size <= 0 || cd.offset + cd.size > fileLength) {
            throw IOException("这个链接既不是 payload.bin，也不像 OTA zip")
        }
        val cdBytes = reader.read(url, cd.offset, cd.size.toInt())
            ?: throw IOException("读不到 zip 中央目录")

        val entry = ZipFileUtils.locateEntries(cdBytes, setOf(PayloadBinUtils.PAYLOAD_ENTRY))[
                PayloadBinUtils.PAYLOAD_ENTRY
        ] ?: throw IOException("zip 里没有 " + PayloadBinUtils.PAYLOAD_ENTRY)

        if (entry.method != 0) {
            throw IOException(
                "zip 里的 payload.bin 是压缩存放的（method=" + entry.method +
                        "），只支持 Stored 方式"
            )
        }
        val headerOffset = entry.localHeaderOffset
        if (headerOffset !in 0..<fileLength) {
            throw IOException("zip local header 偏移越界")
        }
        val probeSize = min(fileLength - headerOffset, LOCAL_HEADER_PROBE_SIZE.toLong()).toInt()
        val localHeader = reader.read(url, headerOffset, probeSize)
            ?: throw IOException("读不到 payload.bin 的 local header")
        val innerOffset = ZipFileUtils.locateLocalFileOffset(localHeader)
        if (innerOffset !in 0..probeSize.toLong()) {
            throw IOException("解析 payload.bin local header 失败")
        }
        val payloadStart = headerOffset + innerOffset
        log.accept(
            "在 OTA zip 里定位到 payload.bin：偏移 " + payloadStart +
                    "（" + formatSize(entry.uncompressedSize) + "）"
        )
        return payloadStart
    }

    private fun writeExtents(
        raf: RandomAccessFile, data: ByteArray, extents: List<PayloadBinUtils.Extent>,
        blockSize: Long
    ) {
        var pos = 0
        for (ext in extents) {
            val len = (ext.numBlocks * blockSize).toInt()
            if (len <= 0) {
                continue
            }
            if (pos + len > data.size) {
                throw IOException("解压出来的数据不够写满 extent（需要 " + (pos + len) + "，只有 " + data.size + "）")
            }
            raf.seek(ext.startBlock * blockSize)
            raf.write(data, pos, len)
            pos += len
        }
    }

    private fun formatSize(bytes: Long): String {
        if (bytes < 1024) {
            return "$bytes B"
        }
        val kb = bytes / 1024.0
        if (kb < 1024) {
            return String.format(Locale.US, "%.0f KB", kb)
        }
        val mb = kb / 1024.0
        if (mb < 1024) {
            return String.format(Locale.US, "%.1f MB", mb)
        }
        return String.format(Locale.US, "%.2f GB", mb / 1024.0)
    }
}
