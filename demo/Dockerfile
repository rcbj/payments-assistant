# SPDX-FileCopyrightText: 2026 Iya CyberSecurity Solutions, LLC
# SPDX-License-Identifier: BUSL-1.1
#
# The demo's set-up, and its payroll service. Its context is the repository.
FROM python:3.14-slim
RUN apt-get update && apt-get install -y --no-install-recommends git openssl && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY Cargo.toml ./
COPY setup/register.py setup/payments-assistant.json setup/
# The library's registration script, at the revision Cargo.toml names.
RUN python3 -B -c 'import sys; sys.path.insert(0, "setup"); import register; register.fetched(register.HERE / "generated" / "library")'
COPY demo demo
# A volume made from these is the assistant's user's.
RUN for one in gateway assistant payroll; do install -d -o 10001 -g 10001 /run/demo/$one; done
USER 10001
CMD ["python3", "-B", "/app/demo/setup.py"]
