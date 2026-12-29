import requests


def price(sku):
    url = f"https://catalog.example.com/prices/{sku}"
    return requests.get(url).json()["price"]
