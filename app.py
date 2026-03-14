from flask import Flask, render_template, request
from stegano import lsb
from werkzeug.utils import secure_filename
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from PIL import Image
import base64, zlib, os, uuid
from flask import send_from_directory

app = Flask(__name__)
app.config['UPLOAD_FOLDER'] = 'uploads'
os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)

ALLOWED = {'png', 'jpg', 'jpeg', 'bmp', 'tiff'}
app.config['MAX_CONTENT_LENGTH'] = 12 * 1024 * 1024  


def allowed_file(filename):
    return '.' in filename and filename.rsplit('.', 1)[1].lower() in ALLOWED

def derive_key(passphrase: str, salt: bytes, iterations: int = 200_000) -> bytes:
    """Derive a 32-byte Fernet key from passphrase + salt"""
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=iterations,
    )
    raw = kdf.derive(passphrase.encode('utf-8'))
    return base64.urlsafe_b64encode(raw)


@app.route('/')
def home():
    return render_template('home.html')


@app.route('/hide', methods=['GET', 'POST'])
def hide_message():
    msg = ""
    download_file_name = ""  
    if request.method == "POST":
        image = request.files.get("image")
        message = request.form.get("message", "")
        passphrase = request.form.get("passphrase", "")

        if not image or not allowed_file(image.filename):
            msg = "❌ Please upload a valid image."
        elif not message:
            msg = "❌ Please enter a message."
        elif not passphrase:
            msg = "❌ Please enter a passphrase."
        else:
            filename = secure_filename(image.filename)
            input_path = os.path.join(app.config['UPLOAD_FOLDER'], filename)
            image.save(input_path)

           
            compressed = zlib.compress(message.encode())
            salt = os.urandom(16)
            key = derive_key(passphrase, salt)
            fernet = Fernet(key)
            token = fernet.encrypt(compressed)

            combined = base64.urlsafe_b64encode(salt + token).decode()
            img = Image.open(input_path)
            secret = lsb.hide(img, combined)

            
            out_name = f"stego_{uuid.uuid4().hex}.png"
            out_path = os.path.join(app.config['UPLOAD_FOLDER'], out_name)
            secret.save(out_path)

            
            msg = (
                f"✅ Message hidden & encrypted!<br>"
                f"Saved as: <b>{out_name}</b><br>"
                f"<a href='/download/{out_name}' class='btn'>⬇ Download Stego Image</a>"
            )

    return render_template('hide.html', message=msg)



@app.route('/reveal', methods=['GET', 'POST'])
def reveal_message():
    msg = ""
    if request.method == "POST":
        image = request.files.get("image")
        passphrase = request.form.get("passphrase", "")

        if not image or not allowed_file(image.filename):
            msg = "❌ Please upload a valid image."
        elif not passphrase:
            msg = "❌ Please enter your passphrase."
        else:
            filename = secure_filename(image.filename)
            path = os.path.join(app.config['UPLOAD_FOLDER'], filename)
            image.save(path)
            try:
                payload_b64 = lsb.reveal(path)
                if not payload_b64:
                    msg = "❌ No hidden message found!"
                else:
                    combined = base64.urlsafe_b64decode(payload_b64)
                    salt, token = combined[:16], combined[16:]
                    key = derive_key(passphrase, salt)
                    fernet = Fernet(key)
                    data = fernet.decrypt(token)
                    message = zlib.decompress(data).decode()
                    msg = f"🕵️‍♂️ Hidden Message:<br><div class='output'>{message}</div>"
            except InvalidToken:
                msg = "⚠️ Wrong passphrase or corrupted data!"
            except Exception as e:
                msg = f"⚠️ Error: {str(e)}"

    return render_template('reveal.html', message=msg)


@app.route('/download/<filename>')
def download_file(filename):
    """Serve file from uploads folder for download"""
    return send_from_directory(app.config['UPLOAD_FOLDER'], filename, as_attachment=True)


if __name__ == '__main__':
    app.run(debug=True)
