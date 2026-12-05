import os
from functools import lru_cache
from pathlib import Path

from dotenv import load_dotenv
from supabase import Client, create_client

BASE_DIR = Path(__file__).resolve().parent.parent
load_dotenv(BASE_DIR / '.env')


def get_bucket_name() -> str:
    bucket = os.getenv('SUPABASE_BUCKET_NAME', '').strip()
    if not bucket:
        raise ValueError('SUPABASE_BUCKET_NAME is missing. Check your .env file.')
    return bucket


@lru_cache(maxsize=1)
def get_supabase_client() -> Client:
    url = os.getenv('SUPABASE_URL', '').strip()
    secret_key = os.getenv('SUPABASE_SECRET_KEY', '').strip()
    if not url or not secret_key:
        raise ValueError('Supabase credentials (SUPABASE_URL, SUPABASE_SECRET_KEY) are missing.')
    return create_client(url, secret_key)
