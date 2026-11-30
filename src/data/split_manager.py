"""
AWID3 Dataset Split Manager
Defines, verifies, and exports capture/file-based train, validation, and test splits.
Guarantees zero overlap across partitions and isolates baseline normal captures from attack evaluation sets.
"""

import os
import json
from typing import Dict, List, Tuple, Any


class AWID3SplitManager:
    """
    Manages partition assignments for AWID3 unsupervised anomaly detection experiments.
    """

    def __init__(self, processed_root: str):
        self.processed_root = processed_root

    @staticmethod
    def get_standard_baseline_splits() -> Dict[str, List[Tuple[str, str]]]:
        """
        Defines the controlled benchmark split:
        - Train: 5 representative pure normal splits from early capture stages (~250,000 normal packets).
        - Validation: 5 separate, distinct pure normal splits (~250,000 normal packets) for unsupervised thresholding.
        - Test: 13 peak-attack splits across all 13 AWID3 categories (~650,000 packets) for comprehensive multi-threat evaluation.
        """
        train_splits = [
            ("1.Deauth", "Deauth_0"),
            ("2.Disas", "Disas_0"),
            ("4.Rogue_AP", "RogueAP_0"),
            ("5.Krack", "Krack_0"),
            ("12.Evil_Twin", "Evil_Twin_0")
        ]

        val_splits = [
            ("1.Deauth", "Deauth_1"),
            ("2.Disas", "Disas_1"),
            ("4.Rogue_AP", "RogueAP_1"),
            ("5.Krack", "Krack_1"),
            ("12.Evil_Twin", "Evil_Twin_1")
        ]

        test_splits = [
            ("1.Deauth", "Deauth_30"),
            ("2.Disas", "Disas_34"),
            ("3.(Re)Assoc", "(Re)Assoc_24"),
            ("4.Rogue_AP", "RogueAP_29"),
            ("5.Krack", "Krack_26"),
            ("6.Kr00k", "Kr00k_40"),
            ("7.SSH", "SSH_31"),
            ("8.Botnet", "Botnet_25"),
            ("9.Malware", "Malware_40"),
            ("10.SQL_Injection", "SQL_Injection_36"),
            ("11.SSDP", "SSDP_161"),
            ("12.Evil_Twin", "Evil_Twin_42"),
            ("13.Website_spoofing", "Website_spoofing_52")
        ]

        # Verify zero overlap between splits
        train_set = set(train_splits)
        val_set = set(val_splits)
        test_set = set(test_splits)

        assert len(train_set.intersection(val_set)) == 0, "Overlap between Train and Val!"
        assert len(train_set.intersection(test_set)) == 0, "Overlap between Train and Test!"
        assert len(val_set.intersection(test_set)) == 0, "Overlap between Val and Test!"

        return {
            "train": train_splits,
            "validation": val_splits,
            "test": test_splits
        }

    def export_split_manifest(self, output_path: str, split_dict: Dict[str, List[Tuple[str, str]]]):
        """Saves the exact file assignments into a JSON manifest."""
        manifest = {
            "description": "AWID3 Controlled File-Based Splits for Unsupervised Anomaly Detection",
            "train_splits_count": len(split_dict["train"]),
            "validation_splits_count": len(split_dict["validation"]),
            "test_splits_count": len(split_dict["test"]),
            "train_files": [{"category": c, "split": b} for c, b in split_dict["train"]],
            "validation_files": [{"category": c, "split": b} for c, b in split_dict["validation"]],
            "test_files": [{"category": c, "split": b} for c, b in split_dict["test"]]
        }
        os.makedirs(os.path.dirname(output_path), exist_ok=True)
        with open(output_path, "w", encoding="utf-8") as f:
            json.dump(manifest, f, indent=2)
        return manifest
