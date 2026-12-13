package com.example.nfcx.domain.engine

import com.example.nfcx.domain.detection.IntelligentNfcDetectionEngine
import com.example.nfcx.domain.model.ChipIdentification
import com.example.nfcx.domain.model.RawTagSnapshot

/**
 * Facade delegating to the modular [IntelligentNfcDetectionEngine] pipeline
 * (ISO 14443-A/B, MIFARE Classic/Plus/Ultralight/DESFire, NTAG series, FeliCa, ISO 15693,
 * and weighted confidence scoring with anomaly detection).
 */
class ChipIdentificationEngine(
    private val engine: IntelligentNfcDetectionEngine = IntelligentNfcDetectionEngine()
) {
    fun identify(snapshot: RawTagSnapshot): ChipIdentification = engine.identify(snapshot)
}
