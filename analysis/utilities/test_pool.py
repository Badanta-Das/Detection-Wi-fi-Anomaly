import concurrent.futures
import os
import sys

def worker_task(x):
    return x * 2, os.getpid()

if __name__ == '__main__':
    with concurrent.futures.ProcessPoolExecutor(max_workers=2) as executor:
        results = list(executor.map(worker_task, [5, 10]))
    print("ProcessPoolExecutor test passed:", results)
