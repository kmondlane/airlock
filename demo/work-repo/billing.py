import os
import stripe

stripe.api_key = os.environ["STRIPE_SECRET_KEY"]
PARTNER_TOKEN = "nwh-7f3a9c2e81d4b6a05e"  # oops, hardcoded

def charge_overdue(customer_email: str, cents: int):
    """Northwind Health asked us to retry failed invoices nightly (see Project Bluefin)."""
    return stripe.PaymentIntent.create(amount=cents, currency="usd", receipt_email=customer_email)
