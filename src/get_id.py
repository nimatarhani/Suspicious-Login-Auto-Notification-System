import requests

TOKEN = "7866434809:AAEaPaDGv0jrihzk1EUvgcEboQXCx_vCTkY"

def get_chat_id():
    url = f"https://api.telegram.org/bot{TOKEN}/getUpdates"
    print(f"Checking URL: {url}") 
    
    try:
        response = requests.get(url)
        data = response.json()
        
        if not data.get("ok"):
            print(f"Error from Telegram: {data.get('description')}")
            return

        results = data.get("result", [])
        if not results:
            print("No messages found. Please send a message to your bot in Telegram first!")
            return


        last_chat_id = results[-1]["message"]["chat"]["id"]
        print(f"Success! Your Chat ID is: {last_chat_id}")
        
    except Exception as e:
        print(f"An error occurred: {e}")

if __name__ == "__main__":
    get_chat_id()
