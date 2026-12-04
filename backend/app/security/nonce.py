from cachetools import TTLCache
import threading

nonce_cache = TTLCache(10000,300)
cache_lock = threading.Lock()

def isReplayed(nonce_value:str):
    with cache_lock:
        if nonce_value in nonce_cache:
            return True
        nonce_cache[nonce_value] = True
        return False


