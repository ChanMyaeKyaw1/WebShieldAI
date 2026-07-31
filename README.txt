python populate_blacklist.py // for fetching database -> blacklist urls


pip install mitmproxy requests // for without needed chrome extension

Step 2: Create sys_proxy.py in your project root
Create a new file named sys_proxy.py right alongside manage.py:

Step 3: Set Up macOS System Proxy Settings To tell Safari, Chrome, Firefox, and macOS apps to send traffic through your proxy:
Open System Settings on your Mac.
Go to Network $\rightarrow$ Click your active network connection (Wi-Fi or Ethernet) $\rightarrow$ Click Details...
Select Proxies from the left menu.Turn ON Web Proxy (HTTP) and set:
    Server: 127.0.0.1
    Port: 8080

Turn ON Secure Web Proxy (HTTPS) and set:
    Server: 127.0.0.1
    Port: 8080
Click OK and Apply.


Step 4: Run the System Protection Stack
Open two terminal windows:

Terminal 1 (Django Server):
    Bash
    python manage.py runserver

Terminal 2 (System-Wide Proxy Listener):
    Bash
    mitmdump -s sys_proxy.py -p 8080
