# Static analysis fixture. This file is excluded from deployment and CI scanning.
import requests


def configuration_example(url):
    return requests.get(url, verify=False, timeout=5)

