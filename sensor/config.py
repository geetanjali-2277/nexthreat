import os


API_URL = os.environ.get("API_URL", "http://127.0.0.1:8000")
SENSOR_KEY = os.environ.get("SENSOR_KEY", "")
BATCH_SIZE = int(os.environ.get("SENSOR_BATCH_SIZE", "500"))
REQUEST_TIMEOUT = float(os.environ.get("SENSOR_REQUEST_TIMEOUT", "10.0"))