
import requests
import ipaddress


def get_ip_location(ip_address):
    try:
        ip = ipaddress.ip_address(ip_address)

        if not ip.is_global:
            return {
                "status": "error",
                "message": "This is not a public IP address."
            }

        response = requests.get(
            f"https://ipwho.is/{ip}",
            headers={"User-Agent": "Mozilla/5.0"},
            timeout=20
        )

        response.raise_for_status()
        data = response.json()

        if not data.get("success"):
            return {
                "status": "error",
                "message": data.get("message", "Location information unavailable.")
            }

        location = data.get("connection", {})

        return {
            "status": "success",
            "ip": str(ip),
            "city": data.get("city", "Unknown"),
            "region": data.get("region", "Unknown"),
            "country": data.get("country", "Unknown"),
            "latitude": data.get("latitude"),
            "longitude": data.get("longitude"),
            "isp": location.get("isp", "Unknown")
        }

    except ValueError:
        return {
            "status": "error",
            "message": "Please enter a valid IP address."
        }

    except requests.RequestException as e:
        return {
            "status": "error",
            "message": f"Connection error: {e}"
        }

    except Exception as e:
        return {
            "status": "error",
            "message": str(e)
        }
