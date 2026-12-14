"""The admin API and the public link pages, one router per area."""
from . import acme, auth, clients, dashboard, devices, links, logs, mail, network, relay, router, server, telegram, xray

# In this order on the app (the first matching route answers).
ROUTERS = [auth.router, dashboard.router, clients.router, devices.router, router.router, relay.router, telegram.router, xray.router, mail.router, server.router, logs.router, network.router, acme.router, links.router]
