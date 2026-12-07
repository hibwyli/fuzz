FROM daybreak2019/pyrtfuzz:v1.1

# Legacy PyGen-only image.  For a self-contained image that also installs
# tool/fuzz_module.sh, build Dockerfile.snakecharmer from the repository root.

COPY pygen/script.py /root/PyRTFuzz/apispec/PyGen/pygen/script.py
COPY pygen/snake_diversity.py /root/PyRTFuzz/apispec/PyGen/pygen/snake_diversity.py

RUN set -e; \
    for version in 3.7 3.8 3.9; do \
        cp /root/PyRTFuzz/apispec/PyGen/pygen/script.py \
           "/root/anaconda3/lib/python${version}/site-packages/pygen/script.py"; \
        cp /root/PyRTFuzz/apispec/PyGen/pygen/snake_diversity.py \
           "/root/anaconda3/lib/python${version}/site-packages/pygen/snake_diversity.py"; \
    done
