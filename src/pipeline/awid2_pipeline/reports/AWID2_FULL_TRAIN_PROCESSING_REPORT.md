# AWID2 — FULL_TRAIN PROCESSING & VALIDATION REPORT

**Status:** `COMPLETED_AND_VALIDATED`  
**Verdict:** **PASSED** (Passed 13 / 13 Quality Gates)  
**Processed Rows:** `162,375,247` / `162,375,247` (100.00%)  
**Total Runtime:** `5811.81` seconds (`27,938.9` rows/sec)  
**Peak Process-Tree RSS:** `736.86` MB  

---

## 1. Parquet Storage Artifacts

| Artifact | Size on Disk | SHA-256 Digest |
| :--- | :--- | :--- |
| `features.parquet` | 5,750,746,369 bytes | `7a86e27e6cb00c77d450de9edd98e94db0196ae8ce95c2e9a532afa20e5598f1` |
| `labels_cls.parquet` | 1,551,866,114 bytes | `32c5c25a2c241345cbd437b4a84bdd4ce373f80e0165bef35ae56b1c3c1d95d5` |
| `labels_atk.parquet` | 1,551,861,444 bytes | `2f8f5292d02838eabeb29dd62f82670c92b8b824af95c60cd43dbf0d140b6882` |

---

## 2. Ground-Truth Label Distribution

### CLS (Macro Ground Truth)
| Class | Count | Percentage |
| :--- | :--- | :--- |
| `normal` | 157,749,037 | 97.15% |
| `impersonation` | 1,884,378 | 1.16% |
| `injection` | 1,530,373 | 0.94% |
| `flooding` | 1,211,459 | 0.75% |

### ATK (Micro Ground Truth)
| Class | Count | Percentage |
| :--- | :--- | :--- |
| `normal` | 157,749,037 | 97.15% |
| `cafe_latte` | 1,860,780 | 1.15% |
| `arp` | 1,529,284 | 0.94% |
| `deauthentication` | 817,954 | 0.50% |
| `beacon` | 170,826 | 0.11% |
| `probe_response` | 117,252 | 0.07% |
| `authentication_request` | 93,011 | 0.06% |
| `evil_twin` | 23,598 | 0.01% |
| `amok` | 12,416 | 0.01% |
| `fragmentation` | 1,089 | 0.00% |

---

## 3. Quality Gate Evaluation (13 / 13 Passed)

| Gate ID | Verdict |
| :--- | :--- |
| `GATE-01_row_count_preservation` | **PASS** |
| `GATE-02_per_file_reconciliation` | **PASS** |
| `GATE-03_feature_schema` | **PASS** |
| `GATE-04_float32_dtypes` | **PASS** |
| `GATE-05_null_and_nan_separation` | **PASS** |
| `GATE-06_infinity_detection` | **PASS** |
| `GATE-07_physical_feature_bounds` | **PASS** |
| `GATE-08_feature_label_separation` | **PASS** |
| `GATE-09_unique_continuous_row_ids` | **PASS** |
| `GATE-10_cross_file_row_correspondence` | **PASS** |
| `GATE-11_source_provenance` | **PASS** |
| `GATE-12_timestamp_session_validation` | **PASS** |
| `GATE-13_sentinel_truncation_rule` | **PASS** |

---

## 4. Per-File Reconciliation & Throughput

| File ID | Rows Processed | Runtime | Throughput |
| :--- | :--- | :--- | :--- |
| File `1` | 467,262 | 9.88s | 47,308.9 r/s |
| File `2` | 203,789 | 4.46s | 45,695.1 r/s |
| File `3` | 188,458 | 4.12s | 45,792.6 r/s |
| File `4` | 191,033 | 3.83s | 49,897.5 r/s |
| File `5` | 184,742 | 3.60s | 51,294.2 r/s |
| File `6` | 192,211 | 3.83s | 50,222.2 r/s |
| File `7` | 224,933 | 4.29s | 52,428.9 r/s |
| File `8` | 846,419 | 19.41s | 43,610.4 r/s |
| File `9` | 3,545,141 | 78.66s | 45,066.3 r/s |
| File `10` | 339,312 | 9.20s | 36,901.4 r/s |
| File `11` | 1,021,695 | 20.59s | 49,611.0 r/s |
| File `12` | 200,196 | 4.08s | 49,110.7 r/s |
| File `13` | 182,505 | 3.60s | 50,736.3 r/s |
| File `14` | 190,834 | 3.71s | 51,453.3 r/s |
| File `15` | 976,585 | 17.97s | 54,350.2 r/s |
| File `16` | 1,736,612 | 41.01s | 42,348.1 r/s |
| File `17` | 2,172,449 | 50.72s | 42,828.3 r/s |
| File `18` | 747,713 | 13.78s | 54,249.1 r/s |
| File `19` | 819,837 | 15.88s | 51,640.8 r/s |
| File `20` | 3,426,460 | 65.98s | 51,934.8 r/s |
| File `21` | 2,316,190 | 47.65s | 48,604.5 r/s |
| File `22` | 991,966 | 31.34s | 31,653.1 r/s |
| File `23` | 1,209,508 | 29.06s | 41,625.0 r/s |
| File `24` | 1,062,736 | 20.93s | 50,782.0 r/s |
| File `25` | 1,139,869 | 21.10s | 54,015.9 r/s |
| File `26` | 2,135,790 | 39.05s | 54,688.2 r/s |
| File `27` | 449,162 | 8.50s | 52,831.3 r/s |
| File `28` | 139,210 | 6.72s | 20,701.6 r/s |
| File `29` | 132,599 | 5.86s | 22,613.0 r/s |
| File `30` | 179,093 | 8.40s | 21,308.0 r/s |
| File `31` | 248,707 | 11.20s | 22,206.3 r/s |
| File `32` | 187,665 | 7.23s | 25,959.2 r/s |
| File `33` | 392,229 | 18.66s | 21,023.5 r/s |
| File `34` | 2,023,180 | 75.75s | 26,709.7 r/s |
| File `35` | 4,370,435 | 95.23s | 45,894.0 r/s |
| File `36` | 1,865,979 | 33.99s | 54,903.2 r/s |
| File `37` | 4,121,079 | 75.22s | 54,785.4 r/s |
| File `38` | 4,027,212 | 73.63s | 54,692.7 r/s |
| File `39` | 1,561,534 | 28.75s | 54,309.6 r/s |
| File `40` | 655,362 | 12.36s | 53,019.3 r/s |
| File `41` | 870,622 | 16.47s | 52,859.7 r/s |
| File `42` | 878,090 | 16.92s | 51,885.1 r/s |
| File `43` | 1,279,276 | 27.22s | 46,998.2 r/s |
| File `44` | 1,955,804 | 46.60s | 41,967.8 r/s |
| File `45` | 1,546,144 | 50.58s | 30,568.8 r/s |
| File `46` | 7,417,043 | 191.22s | 38,788.7 r/s |
| File `47` | 6,087,719 | 168.54s | 36,119.4 r/s |
| File `48` | 6,227,641 | 196.20s | 31,740.9 r/s |
| File `49` | 4,594,645 | 153.52s | 29,929.1 r/s |
| File `50` | 3,650,122 | 62.73s | 58,190.9 r/s |
| File `51` | 3,427,466 | 58.44s | 58,652.9 r/s |
| File `52` | 3,287,891 | 56.41s | 58,289.5 r/s |
| File `53` | 201,038 | 4.30s | 46,773.1 r/s |
| File `54` | 199,834 | 4.05s | 49,377.4 r/s |
| File `55` | 248,584 | 9.50s | 26,169.5 r/s |
| File `56` | 610,490 | 23.30s | 26,202.3 r/s |
| File `57` | 1,084,829 | 39.11s | 27,740.1 r/s |
| File `58` | 522,823 | 19.31s | 27,069.3 r/s |
| File `59` | 435,562 | 15.94s | 27,319.7 r/s |
| File `60` | 465,288 | 16.85s | 27,610.9 r/s |
| File `61` | 774,272 | 27.49s | 28,165.9 r/s |
| File `62` | 1,520,687 | 55.75s | 27,278.4 r/s |
| File `63` | 1,460,579 | 52.72s | 27,706.7 r/s |
| File `64` | 1,237,760 | 44.18s | 28,017.3 r/s |
| File `65` | 197,351 | 7.60s | 25,951.5 r/s |
| File `66` | 193,131 | 7.63s | 25,308.4 r/s |
| File `67` | 805,202 | 32.83s | 24,525.1 r/s |
| File `68` | 936,284 | 152.02s | 6,159.0 r/s |
| File `69` | 2,075,171 | 75.24s | 27,580.1 r/s |
| File `70` | 1,518,662 | 56.61s | 26,827.5 r/s |
| File `71` | 3,636,924 | 135.45s | 26,850.9 r/s |
| File `72` | 3,647,310 | 114.18s | 31,944.0 r/s |
| File `73` | 2,112,555 | 83.90s | 25,180.0 r/s |
| File `74` | 2,095,595 | 76.25s | 27,483.4 r/s |
| File `75` | 2,172,646 | 76.94s | 28,236.9 r/s |
| File `76` | 1,402,115 | 50.52s | 27,754.6 r/s |
| File `77` | 488,984 | 18.51s | 26,410.8 r/s |
| File `78` | 469,840 | 17.93s | 26,204.3 r/s |
| File `79` | 442,762 | 16.63s | 26,627.0 r/s |
| File `80` | 711,707 | 25.18s | 28,266.1 r/s |
| File `81` | 1,057,662 | 39.67s | 26,661.5 r/s |
| File `82` | 6,232,183 | 1251.24s | 4,980.8 r/s |
| File `83` | 4,284,941 | 94.07s | 45,551.1 r/s |
| File `84` | 4,783,873 | 94.76s | 50,485.4 r/s |
| File `85` | 2,637,749 | 49.77s | 52,997.4 r/s |
| File `86` | 1,473,947 | 29.27s | 50,350.5 r/s |
| File `87` | 1,466,732 | 29.93s | 49,005.7 r/s |
| File `88` | 1,004,633 | 20.47s | 49,067.0 r/s |
| File `89` | 4,146,199 | 95.63s | 43,357.5 r/s |
| File `90` | 2,593,850 | 110.48s | 23,478.8 r/s |
| File `91` | 1,190,810 | 43.10s | 27,627.4 r/s |
| File `92` | 1,095,466 | 40.21s | 27,242.4 r/s |
| File `93` | 3,367,698 | 147.63s | 22,811.8 r/s |
| File `94` | 3,346,633 | 269.81s | 12,403.7 r/s |
| File `95` | 865,445 | 40.03s | 21,619.1 r/s |
| File `96` | 2,869,287 | 109.12s | 26,294.6 r/s |
