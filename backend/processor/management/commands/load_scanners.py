import os

import yaml
from django.core.management.base import BaseCommand

from processor.models import FileScanner
from processor.scanner_discovery import is_scanner_yaml_filename


class Command(BaseCommand):
    help = "Load file scanners from YAML configurations"

    def handle(self, *args, **options):
        scanner_dir = "processor/parsers"
        loaded_scanners = 0

        self.stdout.write(f"Searching for YAML files in {scanner_dir} and its subdirectories...")

        for root, dirs, files in os.walk(scanner_dir):
            self.stdout.write(f"Checking directory: {root}")
            self.stdout.write(f"Found subdirectories: {', '.join(dirs)}")

            for filename in files:
                if is_scanner_yaml_filename(filename):
                    yaml_path = os.path.join(root, filename)
                    self.stdout.write(f"Found YAML file: {yaml_path}")

                    try:
                        with open(yaml_path, "r") as file:
                            config = yaml.safe_load(file)
                            FileScanner.objects.update_or_create(
                                name=config["name"],
                                defaults={
                                    "description": config["description"],
                                    "scan_type": config["scan_type"],
                                    "pattern": config["pattern"],
                                    "file_type": config["file_type"],
                                    "parser": config["parser"],
                                },
                            )
                            loaded_scanners += 1
                            self.stdout.write(
                                self.style.SUCCESS(
                                    f"Successfully loaded scanner: {config['name']} from {yaml_path}"
                                )
                            )
                    except Exception as e:
                        self.stdout.write(self.style.ERROR(f"Error loading {yaml_path}: {str(e)}"))

        self.stdout.write(self.style.SUCCESS(f"Finished loading {loaded_scanners} scanners"))
