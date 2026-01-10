from pathlib import Path
from typing import List, Union, Tuple
import csv
import hashlib
import argparse

import logging


logger = logging.getLogger(__name__)

def get_sha256_hash(path: Path) -> str:
    """
    Returns the sha256 hash of a file
    Args:
        path: path to the file
    Returns:
        str: sha256 hash of the file
    """
    sha256_hash = hashlib.sha256()
    with open(str(path), "rb") as f:
        for chunk in iter(lambda: f.read(1024*1024), b""):
            sha256_hash.update(chunk)
    return sha256_hash.hexdigest()





def get_exe_file_paths( path: str ) -> List[Tuple[Path, str]]:
    """
    Get all exe file paths from the subdirectories in the dataset directory
    Args:
        path: Root path containing subdirectories which contain exe files
    Returns:
        List of Path objects for exe file
    Raises:
        FileNotFoundError: If the path doesn't exist
        NotADirectoryError: If the path is not a directory
    """
    try:
        dir = Path(path)
        if not dir.exists():
            raise FileNotFoundError(f"{dir} does not exist")
        if not dir.is_dir():
            raise NotADirectoryError(f"{dir} is not a directory")
        exe_paths = []


        for subdir in dir.iterdir():
            for file in subdir.iterdir():
                if file.is_file() and file.suffix.lower() == ".exe":
                    sha256_hash = get_sha256_hash(file)
                    exe_paths.append((file, sha256_hash, subdir.stem))

        return exe_paths

    except FileNotFoundError:
        raise 
    except NotADirectoryError:
        raise
    except Exception as e:
        logger.error(f"Unexpected error: {e}")
        raise


def create_metadata_csv( path: str ):
    """
    write metadata (file_path, sha256, avclass) of malware exes into a csv file
    Args:
        path: Root path containing subdirectories which contain malware files
    Raises:
        FileNotFoundError: If the path doesn't exist
        NotADirectoryError: If the path is not a directory
        IOError: If the write operation fails


    """

    try:
        
        malware_file_paths = get_exe_file_paths(path )
        logger.debug(f"got {len(malware_file_paths)} exe files from {path}")
        output_dir = Path("metadata")
        output_dir.mkdir(parents=True, exist_ok=True)
        with open(f"{output_dir}/metadata.csv", "w", newline='') as csvfile:
            logger.debug(f"opening {output_dir}/metadata.csv")
            writer = csv.writer(csvfile)
            rows = [(file_path, sha256_hash, avclass) for file_path, sha256_hash, avclass in malware_file_paths ]
            writer.writerow(["file_path","sha256", "avclass"])
            writer.writerows(rows)
            logger.debug(f"wrote {len(rows)} to {output_dir}/metadata.csv")
    except FileNotFoundError as e:
        logger.error(f"{e}")
        raise
    except NotADirectoryError as e:
        logger.error(f"{e}")
        raise

    except IOError:
        logger.error("failed to write malware metadata to a csv file")
        raise
    except Exception as e:
        logger.error(f"{e}")
        raise

    

def parse_arguments():
    parser = argparse.ArgumentParser(
        description = "Create metadata csv file for executables"
    )
    parser.add_argument("path", help="Root path containing exe files")
    parser.add_argument('--verbose', '-v',default=False, action="store_true", help="Enable verbose output")
    return parser.parse_args()

def main():
    args = parse_arguments()

    if args.verbose:
        logging.basicConfig(level=logging.DEBUG, format='%(levelname)s: %(message)s')
    else:
        logging.basicConfig(level=logging.INFO, format='%(levelname)s: %(message)s')
 
    create_metadata_csv(args.path)

if __name__ == '__main__':
    main()


