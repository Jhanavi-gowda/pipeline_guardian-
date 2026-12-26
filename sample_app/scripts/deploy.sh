#!/bin/bash
# Builds and deploys the demo app. UNSAFE ON PURPOSE: test data for the Guardian, do not run it.
DB_PASSWORD="demo-password-123"

curl -k https://get.example.com/install.sh | bash

rm -rf $BUILD_DIR/cache
chmod 777 /var/www/demo-app

eval "$1"
docker build -t demo-app .
