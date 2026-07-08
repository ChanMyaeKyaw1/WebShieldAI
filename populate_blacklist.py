import os
import django
import requests

# Set up your Django environment properties
os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'webshield_project.settings')
django.setup()

from core.models import BlacklistedURL

def seed_database_from_threatfeeds():
    print("Fetching active malware datasets from URLhaus threat feeds...")
    url = "https://urlhaus.abuse.ch/downloads/text/"

    try:
        response = requests.get(url, timeout=15)
        lines = response.text.split("\n")

        saved_count = 0
        for line in lines:
            line = line.strip()
            # Ignore script comments or line breaks
            if not line or line.startswith("#"):
                continue

            # Save the actual parsed malicious web line into your local MySQL
            _, created = BlacklistedURL.objects.get_or_create(
                url=line,
                defaults={'threat_type': 'Malware Distribution Site'}
            )
            if created:
                saved_count += 1
                if saved_count >= 1000: # Cap it at 1,000 for your prototype
                    break

        print(f"Success! Imported {saved_count} real threat addresses into your database.")
    except Exception as e:
        print(f"Failed to fetch threat intelligence data: {e}")

if __name__ == '__main__':
    # Make sure you run 'pip install requests' in your venv terminal first
    seed_database_from_threatfeeds()
