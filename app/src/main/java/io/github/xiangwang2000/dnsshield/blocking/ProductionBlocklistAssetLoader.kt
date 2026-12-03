package io.github.xiangwang2000.dnsshield.blocking

import android.content.res.AssetManager
import java.nio.ByteBuffer
import java.security.MessageDigest

/** Loads and verifies the pinned production blocklist packaged in the APK. */
class ProductionBlocklistAssetLoader internal constructor(
    private val readArtifact: () -> ByteArray,
    private val contract: ProductionBlocklistArtifactContract = ProductionBlocklistArtifact.contract
) {
    val sourceMetadata: RuleSourceMetadata
        get() = contract.sourceMetadata

    @Volatile
    private var cachedBlocklist: CompiledBlocklist? = null

    fun load(): CompiledBlocklist = cachedBlocklist ?: synchronized(this) {
        cachedBlocklist ?: ProductionBlocklistArtifact
            .verify(readArtifact(), contract)
            .also { cachedBlocklist = it }
    }

    companion object {
        const val ASSET_NAME = "active.bin"

        fun fromAssets(
            assets: AssetManager,
            assetName: String = ASSET_NAME
        ): ProductionBlocklistAssetLoader = ProductionBlocklistAssetLoader(
            readArtifact = {
                assets.open(assetName, AssetManager.ACCESS_BUFFER).use { input ->
                    input.readAtMost(ProductionBlocklistArtifact.contract.artifactSize + 1)
                }
            }
        )
    }
}

internal data class ProductionBlocklistArtifactContract(
    val artifactSize: Int,
    val artifactSha256: String,
    val entryCount: Int,
    val sourceName: String = "",
    val sourceRevision: String? = null,
    val sourceDate: String? = null
) {
    val sourceMetadata: RuleSourceMetadata
        get() = RuleSourceMetadata(sourceName, sourceRevision, sourceDate)
}

internal object ProductionBlocklistArtifact {
    val contract = ProductionBlocklistArtifactContract(
        artifactSize = 1_980_464,
        artifactSha256 =
            "4ff5643372b3e2bf9bc6f90a906482e3671b940826f1c937dbe1b8201e4d3522",
        entryCount = 247_555,
        sourceName = "1Hosts Lite + AdGuard DNS Filter",
        sourceRevision = "7a4588e87bcf7e86e0b8169d391b8422bd3c5d36+bef5669f914c1d2419e732feeefde79fcdca0eab",
        sourceDate = "2026-11-05"
    )

    fun verify(
        artifact: ByteArray,
        expected: ProductionBlocklistArtifactContract = contract
    ): CompiledBlocklist {
        require(artifact.size == expected.artifactSize) {
            "Production blocklist size mismatch: expected ${expected.artifactSize}, " +
                "found ${artifact.size}"
        }
        val artifactSha256 = MessageDigest.getInstance("SHA-256")
            .digest(artifact)
            .toArtifactHexString()
        require(artifactSha256 == expected.artifactSha256) {
            "Production blocklist SHA-256 mismatch: expected ${expected.artifactSha256}, " +
                "found $artifactSha256"
        }

        val blocklist = CompiledBlocklist.fromByteBuffer(ByteBuffer.wrap(artifact))
        require(blocklist.entryCount == expected.entryCount) {
            "Production blocklist entry count mismatch: expected ${expected.entryCount}, " +
                "found ${blocklist.entryCount}"
        }
        blocklist.validateSorted()
        return blocklist
    }
}
