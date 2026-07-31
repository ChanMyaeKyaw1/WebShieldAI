import os
import django

# Set up Django environment
os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'webshield_project.settings')  # Replace 'webshield_project' with your main project folder name if different
django.setup()

from django.db.models import Count
from core.models import BlacklistedURL, WhitelistURL

def cleanup_duplicates(model, model_name):
    print(f"Cleaning up duplicates in {model_name}...")

    # Identify URLs with more than 1 entry
    duplicates = (
        model.objects.values('url')
        .annotate(url_count=Count('id'))
        .filter(url_count__gt=1)
    )

    total_deleted = 0
    for item in duplicates:
        url_str = item['url']
        # Retrieve all matching records ordered by ID
        records = list(model.objects.filter(url=url_str).order_by('id'))
        # Exclude the first record, target the rest for deletion
        to_delete = records[1:]

        for record in to_delete:
            record.delete()
            total_deleted += 1

    print(f"Finished {model_name}: Removed {total_deleted} duplicates.\n")

if __name__ == "__main__":
    cleanup_duplicates(BlacklistedURL, "BlacklistedURL")
    cleanup_duplicates(WhitelistURL, "WhitelistURL")
