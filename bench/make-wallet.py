# Python 2: create an empty Bitcoin Core (Berkeley DB, version 60000) wallet in
# the directory given on stdin, using pywallet's own helpers
import sys
sys.argv = ["pywallet.py"]
sys.path.insert(0, "/opt/pywallet")
import pywallet
env = pywallet.create_env(sys.stdin.readline().strip())
pywallet.create_new_wallet(env, "wallet.dat", 60000)
env.close()
