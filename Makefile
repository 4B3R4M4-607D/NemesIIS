.PHONY: help check version clean

help:
	@echo "targets:"
	@echo "  check     syntax + CLI smoke test"
	@echo "  version   print the tool version"
	@echo "  clean     remove __pycache__ and build artefacts"

check:
	python3 -m py_compile exploit.py
	python3 exploit.py --version
	python3 exploit.py --help > /dev/null

version:
	python3 exploit.py --version

clean:
	rm -rf __pycache__ build dist *.egg-info
