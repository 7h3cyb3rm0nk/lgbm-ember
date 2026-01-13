import json
from ember import PEFeatureExtractor 
from pathlib import Path
from typing import List, Dict, Union, Tuple, BinaryIO
import logging
import numpy as np

import csv

logger = logging.getLogger(__name__)
logging.basicConfig(level=logging.DEBUG, format="%(levelname)s: %(message)s")



class MalwareFeatureExtractor(PEFeatureExtractor):
        
    def get_feature_vector(self, raw_features):
        """
        Converts raw features into a numerical vector with a fixed dimension of 2381.
        """
        # Retrieves the byte histogram (256 features)
        byte_histogram = raw_features.get("histogram", [0] * 256)
        logger.debug(f"byte_histogram: {byte_histogram}")

        # Retrieves the byte entropy histogram (256 features)
        byte_entropy_histogram = raw_features.get("byteentropy", [0] * 256)
        logger.debug(f"byte_entropy_histogram: {byte_entropy_histogram}")

        # SectionInfo (255 features)
        sections = raw_features.get("section", {}).get("sections", [])
        section_entry = raw_features.get("section", {}).get("entry", "").ljust(5, '\x00')[:5]
        section_sizes = [s.get("size", 0) for s in sections][:50] + [0] * (50 - len(sections))
        section_entropies = [s.get("entropy", 0) for s in sections][:50] + [0] * (50 - len(sections))
        section_virtual_sizes = [s.get("vsize", 0) for s in sections][:50] + [0] * (50 - len(sections))
        section_props = [len(s.get("props", [])) for s in sections][:50] + [0] * (50 - len(sections))

        section_info = (
            [ord(c) for c in section_entry] + section_sizes + section_entropies + section_virtual_sizes + section_props)
        section_info = section_info[:255] + [0] * (255 - len(section_info))
        logger.debug(f"SectionInfo: {section_info}")


        # ImportsInfo (1280 features)
        imports = raw_features.get("imports", {})

        imports_info = []
        for dll, functions in imports.items():
            imports_info.append(len(functions))
            imports_info.extend([ord(c) for c in dll[:10].ljust(10, '\x00')])
        imports_info = imports_info[:1280] + [0] * (1280 - len(imports_info))
        logger.debug(f"ImportsInfo: {imports_info}")

        # ExportsInfo (128 features)
        exports = raw_features.get("exports", [])
        exports_info = [len(exports)] + [ord(c) for e in exports for c in e[:10].ljust(10, '\x00')]
        exports_info = exports_info[:128] + [0] * (128 - len(exports_info))
        logger.debug(f"ExportsInfo: {exports_info}")

        # GeneralFileInfo (10 features)
        general = raw_features.get("general", {})

        general_file_info = [
            general.get("size", 0), general.get("vsize", 0), general.get("has_debug", 0), general.get("exports", 0),
            general.get("imports", 0), general.get("has_relocations", 0), general.get("has_resources", 0),
            general.get("has_signature", 0), general.get("has_tls", 0), general.get("symbols", 0)
        ]
        logger.debug(f"GeneralFileInfo: {general_file_info}")

        # HeaderFileInfo (62 features)
        header = raw_features.get("header", {})
        coff = header.get("coff", {})
        optional = header.get("optional", {})
        header_file_info = [
            coff.get("timestamp", 0), len(coff.get("characteristics", [])),
            optional.get("sizeof_code", 0), optional.get("sizeof_headers", 0), optional.get("sizeof_heap_commit", 0)
        ] + [0] * 57
        header_file_info = header_file_info[:62] + [0] * (62 - len(header_file_info))
        logger.debug(f"HeaderFileInfo: {header_file_info}")

        # StringExtractor (104 features)
        strings = raw_features.get("strings", {})
        string_extractor = [
            strings.get("numstrings", 0), strings.get("avlength", 0.0), strings.get("printables", 0),
            strings.get("entropy", 0.0), strings.get("paths", 0), strings.get("urls", 0),
            strings.get("registry", 0), strings.get("MZ", 0)
        ] + strings.get("printabledist", [0] * 96)
        string_extractor = string_extractor[:104] + [0] * (104 - len(string_extractor))

        logger.debug("StringExtractor: {string_extractor}")

        # DataDirectories (30 features)
        datadirectories = raw_features.get("datadirectories", [])
        data_directories = [val for directory in datadirectories for val in [directory.get("size", 0), directory.get("virtual_address", 0)]]
        data_directories = data_directories[:30] + [0] * (30 - len(data_directories))
        logger.debug(f"DataDirectories: {data_directories}")

        # Combine all features into a single vector
        feature_vector = np.array(
            byte_histogram + byte_entropy_histogram + section_info + imports_info +
                exports_info + general_file_info + header_file_info + string_extractor + data_directories,
            dtype=np.float32,
        )

        # Debugging lengths
        if len(section_info) != 255:
            logger.debug(f"SectionInfo length: {len(section_info)} (Expected: 255)")
        if len(string_extractor) != 104:
            logger.debug(f"StringExtractor length: {len(string_extractor)} (Expected: 104)")
        if len(feature_vector) != 2381:
            logger.debug(f"Feature vector length: {len(feature_vector)} (Expected: 2381)")
        # logger.debug(feature_vector)

        return feature_vector

    def vectorize_file(self, file_path: str) -> np.ndarray:
        with open(file_path, "rb") as f:
            bytez = f.read()
            raw_features = self.raw_features(bytez)
            logger.debug(f"raw features\n\n {raw_features}")
            feature_vector = self.get_feature_vector(raw_features)
            return feature_vector
            
    def collect_metadata(self):
        pass
    def create_jsonl_from_csv(self):
        pass
     

# def write_metadata_to_json(csvpath: Path):
#     json_dir = Path("json")
#     json_dir.mkdir(parents=True, exist_ok=True)
#     with open(csvpath) as csvfile:
#         reader = csv.DictReader(csvfile)
#         jsonfile = open(json_dir/Path("raw_features.jsonl"), "w")
#         for row in reader:
#
#     jsonfile.close()

# write_metadata_to_json(Path("./metadata/metadata.csv"))

extractor = MalwareFeatureExtractor()
extractor.vectorize("../../../malwares/samples/3.Normal_exe/zard/029f01d89f90e20e4641b4bc9595c3581ecc106725005681ae83a1a28c82a3e2.exe")
