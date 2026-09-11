import dns.resolver

DEFAULT_DNS_SERVERS = ["8.8.8.8", "1.1.1.1", "9.9.9.9"]

def get_dns_resolver(timeout: float = 3.0) -> dns.resolver.Resolver:
    """
    Returns a configured dnspython Resolver with standard public DNS servers
    for fast, consistent lookups across all environments.
    """
    resolver = dns.resolver.Resolver(configure=False)
    resolver.nameservers = list(DEFAULT_DNS_SERVERS)
    resolver.timeout = timeout
    resolver.lifetime = timeout
    return resolver
