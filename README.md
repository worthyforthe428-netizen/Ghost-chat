# Ghost-chat
ghost chat is an chat that runs only in terminal 
- own invite room
- leightweight
- can be host in server
- open code

## To start host
```bash
python3 ghostchat/ghostchat.py host --name nameofchat
```
It also would generate special key to connect to chat and every trafic goes through an tor

## To connect
```bash
python3 ghostchat/ghostchat.py join --name nameofchat
```
and then you paste the key
/quit - to quit
/clean - clean all your messages
/who - to see all peoples in chat
