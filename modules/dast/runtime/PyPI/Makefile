PYTHON ?= python3

install:
	$(PYTHON) -m pip install -r requirements.txt

doctor:
	./dast doctor

test:
	PYTHONPATH=.. $(PYTHON) -m pytest -q

sandbox-images:
	bash scripts/build_sandbox_images.sh
