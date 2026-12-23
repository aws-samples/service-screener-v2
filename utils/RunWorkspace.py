"""The files a run reads and writes around the scan: the run log, old
account folders, __fork/, slow_checks.log, error.txt / all.csv, output.zip,
and the closing lines."""
import csv
import os
import shutil
import sys
import time
from datetime import datetime

import constants as _C
from utils.Config import Config
from utils.Tools import _warn

def setup_logging():
    """Setup logging to capture all output to a timestamped log file"""
    # Create timestamp for log filename
    timestamp = datetime.now().strftime("%Y%m%d%H%M%S")
    log_filename = f"ssv2-{timestamp}.log"
    
    # Create logs directory if it doesn't exist
    os.makedirs('logs', exist_ok=True)
    log_filepath = os.path.join('logs', log_filename)
    
    # Create a custom logger that captures print statements without buffering
    class TeeOutput:
        def __init__(self, original_stdout, log_file_path):
            self.original_stdout = original_stdout
            self.log_file_path = log_file_path
            
        def write(self, message):
            # Write to original stdout immediately (console)
            self.original_stdout.write(message)
            self.original_stdout.flush()
            
            # Also write to log file immediately (no buffering)
            if message.strip():  # Only log non-empty messages
                try:
                    with open(self.log_file_path, 'a', encoding='utf-8') as log_file:
                        timestamp = datetime.now().strftime('%Y-%m-%d %H:%M:%S')
                        log_file.write(f"{timestamp} - {message.strip()}\n")
                        log_file.flush()  # Force immediate write to disk
                except Exception as e:
                    # If logging fails, don't break the main process
                    pass
                
        def flush(self):
            self.original_stdout.flush()
    
    # Redirect stdout to capture print statements
    sys.stdout = TeeOutput(sys.stdout, log_filepath)
    
    # Write initial log entries
    print(f"=== Service Screener v2 - Scan Started ===")
    print(f"Log file: {log_filepath}")
    print(f"Timestamp: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print("=" * 50)
    
    return log_filepath


def clearOldAccountFolders():
    """Cleanup existing static resources if any: adminlte/aws/<numeric>/."""
    for file in os.listdir(_C.ADMINLTE_DIR):
        if file.isnumeric() == True:
            shutil.rmtree(_C.ADMINLTE_DIR + '/' + file)


def initSlowChecksLog():
    """Initialize per-run slow-checks log. Overwritten on each scan start;
    Evaluator.runSingleCheck / Evaluator.run() append rows when a check
    takes >= 3s. Path is stored in Config so drivers can find it."""
    try:
        slow_log_dir = Config.get('HTML_ACCOUNT_FOLDER_FULLPATH')
        if slow_log_dir:
            os.makedirs(slow_log_dir, exist_ok=True)
            slow_log_path = os.path.join(slow_log_dir, 'slow_checks.log')
            with open(slow_log_path, 'w', encoding='utf-8', newline='') as _slf:
                csv.writer(_slf).writerow(['service', 'resource', 'check', 'duration_s'])
            Config.set('slow_log_path', slow_log_path)
    except Exception as _e:
        _warn(f"Could not initialize slow_checks.log: {_e}")


def prepareForkDir():
    """Create __fork/, remove old *.json and all.csv, start an empty tail.txt."""
    directory = '__fork'
    if not os.path.exists(directory):
        os.mkdir(directory)

    files_in_directory = os.listdir(directory)
    filtered_files = [file for file in files_in_directory if (file.endswith(".json") or file=='all.csv')]
    for file in filtered_files:
        path_to_file = os.path.join(directory, file)
        os.remove(path_to_file)

    with open(directory + '/tail.txt', 'w') as fp:
        pass


def clearOldOutputs(acctDir):
    """Remove the account's old error.txt / all.csv, adminlte/aws/*XX/ folders
    and output.zip; leaves the current folder at ROOT_DIR."""
    filetodel = acctDir + '/error.txt'
    if os.path.exists(filetodel):
        os.remove(filetodel)

    filetodel = acctDir + '/all.csv'
    if os.path.exists(filetodel):
        os.remove(filetodel)

    directory = _C.ADMINLTE_DIR
    files_in_directory = os.listdir(directory)
    filtered_folders = [folder for folder in files_in_directory if folder.endswith("XX")]
    for folder in filtered_folders:
        path_to_folder = os.path.join(directory, folder)
        shutil.rmtree(path_to_folder)

    os.chdir(_C.ROOT_DIR)
    filetodel = _C.ROOT_DIR + '/output.zip'
    if os.path.exists(filetodel):
        os.remove(filetodel)


def moveForkLogs(acctDir):
    """Remove __fork/tail.txt; move __fork/error.txt and all.csv into the account folder."""
    filetodel = _C.FORK_DIR + '/tail.txt'
    if os.path.exists(filetodel):
        os.remove(filetodel)

    src = _C.FORK_DIR + '/error.txt'
    if os.path.exists(src):
        dest = acctDir + '/error.txt'
        os.rename(src, dest)

    src = _C.FORK_DIR + '/all.csv'
    if os.path.exists(src):
        dest = acctDir + '/all.csv'
        os.rename(src, dest)


def packageOutput():
    """Zip adminlte/ into output.zip and say where it is."""
    adminlteDir = _C.ADMINLTE_ROOT_DIR
    shutil.make_archive('output', 'zip', adminlteDir)

    print("Pages generated, download \033[1;42moutput.zip\033[0m to view")
    print("CloudShell user, you may use this path: \033[1;42m =====> \033[0m " + os.path.join(_C.ROOT_DIR, 'output.zip') + " \033[1;42m <===== \033[0m")


def printSlowChecksSummary():
    """Summarize slow-checks log if any entries beyond the header were written."""
    _slow_log_path = Config.get('slow_log_path')
    if _slow_log_path and os.path.exists(_slow_log_path):
        try:
            with open(_slow_log_path, 'r', encoding='utf-8') as _slf:
                _n_slow = max(0, sum(1 for _ in _slf) - 1)  # exclude header
            if _n_slow > 0:
                print("Performance report: {} slow checks logged to {}".format(_n_slow, _slow_log_path))
        except Exception:
            pass  # nosec B110 — slow-check log init is best-effort


def printCompletion(scriptStartTime, log_filepath):
    scriptTimeSpent = round(time.time() - scriptStartTime, 3)
    print("@ Thank you for using {}, script spent {}s to complete @".format(Config.ADVISOR['TITLE'], scriptTimeSpent))

    # Log completion
    print("=" * 50)
    print(f"=== Service Screener v2 - Scan Completed ===")
    print(f"Total execution time: {scriptTimeSpent}s")
    print(f"Log saved to: {log_filepath}")
    print(f"Completed at: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    print("=" * 50)
