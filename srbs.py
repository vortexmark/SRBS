# 1. Create and enter the project folder
mkdir srbs
cd srbs

# 2. Create a virtual environment
python -m venv venv

# 3. Activate the virtual environment
# On Windows:
venv\Scripts\activate
# On Linux/macOS:
source venv/bin/activate

# 4. Install the cryptography library
pip install cryptography

# 5. Create the modular folder layout
mkdir modules
mkdir sandbox_dir