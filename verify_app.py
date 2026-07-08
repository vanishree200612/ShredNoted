import json
import urllib.request
from app import app, Secret

client = app.test_client()

home = client.get('/')
health = client.get('/health')
create_resp = client.post('/create', data={'text': 'hello', 'views': '1', 'expiry': 'never'})
create_payload = create_resp.get_json()
secret_id = create_payload['id']
decrypt_resp = client.post(f'/s/{secret_id}/decrypt', data={'password': ''})
decrypt_payload = decrypt_resp.get_json()

with app.app_context():
    db_rows = Secret.query.count()

print('home_status', home.status_code)
print('health_status', health.status_code)
print('create_status', create_resp.status_code)
print('decrypt_status', decrypt_resp.status_code)
print('create_payload', json.dumps(create_payload))
print('decrypt_payload', json.dumps(decrypt_payload))
print('db_rows', db_rows)
