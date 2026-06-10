import logging
from logging.handlers import RotatingFileHandler
from flask import Flask, request, jsonify

# --- Boilerplate Setup ---
# Set up a specific logger with our desired output level
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(message)s',
    datefmt='%Y-%m-%d %H:%M:%S',
    handlers=[
        RotatingFileHandler('network_events.log', maxBytes=10485760, backupCount=5),
        logging.StreamHandler()
    ]
)

# Create the Flask web application
app = Flask(__name__)

# --- API Endpoint ---
@app.route('/log', methods=['POST'])
def receive_log():
    """
    Receives JSON log data from sensors and writes it to the log file.
    """
    # Get the JSON data sent from the sensor
    data = request.get_json()

    if not data:
        return jsonify({"status": "error", "message": "No data received"}), 400

    # Log the received data as an informational message
    logging.info(data)

    # Send a confirmation response back to the sensor
    return jsonify({"status": "success", "message": "Log received"}), 200

# --- Main Execution ---
if __name__ == '__main__':
    # Run the app, making it accessible from the outside world (0.0.0.0)
    # on the port we opened in the firewall (8080).
    app.run(host='0.0.0.0', port=8080)
