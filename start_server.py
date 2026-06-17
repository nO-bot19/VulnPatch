import uvicorn
import sys
import os

os.chdir("c:\\Git Test2\\vulngraph")
sys.path.insert(0, ".")

uvicorn.run("api.server:app", host="127.0.0.1", port=8888)