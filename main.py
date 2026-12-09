import asyncio, datetime, os, secrets, resend, dotenv, hashlib, random
from typing import Literal
from contextlib import asynccontextmanager
from censor import censor_text, has_profanity
from psycopg import IntegrityError
from psycopg.types.json import Jsonb
from psycopg_pool import AsyncConnectionPool
from fastapi import FastAPI, Depends, WebSocket, WebSocketDisconnect, Body, Request
from fastapi.responses import JSONResponse, FileResponse, Response
from argon2 import PasswordHasher
from email_validator import validate_email, EmailNotValidError
from argon2.exceptions import VerifyMismatchError
from jinja2 import Template
ph = PasswordHasher()
connections, verifers = {}, {}
dotenv.load_dotenv(".env")
url = os.getenv("url")
pool = None
@asynccontextmanager
async def lifespan(app: FastAPI):
    global pool
    pool = AsyncConnectionPool(
        conninfo=url,
        min_size=1,
        max_size=10,
        max_idle=30,
        max_lifetime=120,
        check=AsyncConnectionPool.check_connection,
        reconnect_timeout=30,
        open=False,
        kwargs={
            "connect_timeout": 10,
            "prepare_threshold": None,
            "keepalives": 1,
            "keepalives_idle": 15,
            "keepalives_interval": 5,
            "keepalives_count": 3,
            "tcp_user_timeout": 5000
        }
    )

    print("Бе-бе-бе!")
    await pool.open(wait=True)
    print("[+] Ожидаю готовности физического коннекта от NeonDB...")
    try:
        await asyncio.wait_for(pool.wait(), timeout=10.0)
    except asyncio.TimeoutError:
        print("[-] Ошибка: База данных NeonDB не ответила за 10 секунд!")
        raise RuntimeError("Не удалось подключиться к БД при старте")
    print("[+] База на связи!\n[+] КРЕАТИНГ ТАБЛОВ. СКОРМИТЕ СВОЕМУ ПОПУГАЮ ЖАКО, ОТ ЭТОГО ЗАВИСИТ ЖИЗНЬ.")
    async with pool.connection() as db:
        async with db.cursor() as cursor:
            await cursor.execute("SELECT 1;")
    print("[+] База проверена, стартуем!")
    yield
    await pool.close()
async def get_db():
    async with pool.connection() as db:
        yield db
app = FastAPI(lifespan=lifespan)
resend.api_key = os.getenv("rak")
@app.options("/{username}")
async def accessinfo():
    return Response(
        status_code=200,
        headers={
            "Access-Control-Allow-Origin": "*",
            "Access-Control-Allow-Methods": "GET, OPTIONS",
            "Access-Control-Allow-Headers": "*",
        },
    )
@app.options("/trust/{id}")
async def accesstrust():
    return Response(
        status_code=200,
        headers={
            "Access-Control-Allow-Origin": "*",
            "Access-Control-Allow-Methods": "POST, OPTIONS",
            "Access-Control-Allow-Headers": "*",
        },
    )
@app.options("/delete/{id}")
async def accessdel():
    return Response(
        status_code=200,
        headers={
            "Access-Control-Allow-Origin": "*",
            "Access-Control-Allow-Methods": "POST, OPTIONS",
            "Access-Control-Allow-Headers": "*",
        },
    )
@app.options("/verify/{id}")
async def accessverify():
    return Response(
        status_code=200,
        headers={
            "Access-Control-Allow-Origin": "*",
            "Access-Control-Allow-Methods": "POST, OPTIONS",
            "Access-Control-Allow-Headers": "*",
        },
    )
@app.post("/pl")
async def pl(request: Request, data: list = Body(...), db = Depends(get_db)):
            msg = None
            tokens = None
            async with db.transaction():
                async with db.cursor() as cursor:
                        await cursor.execute("SET LOCAL lock_timeout = '2s';")
                        if data[0] == "register":
                            if has_profanity(str(data[1])):
                                return JSONResponse(content={"denied":"uncensored username"}, status_code=403)
                            if len(data) != 4:
                                return JSONResponse(content={"error":f"too {"few" if len(data) < 2 else "many"} args"}, status_code=400)
                            if type(data[3]) != str:
                                return JSONResponse(content={"error":"email must be str"}, status_code=400)
                            try:
                                email = validate_email(data[3],check_deliverability=False)
                            except EmailNotValidError:
                                return JSONResponse(content={"error":"Invalid email"}, status_code=400)
                            data[3] = email.normalized.lower()
                            if type(data[2]) != str:
                                return JSONResponse(content={"error":"password must be str"}, status_code=400)
                            data[1] = " ".join(str(data[1]).split())
                            if len(str(data[1])) > 2:
                                result = all("A" <= c <= "Z" or "a" <= c <= "z" or "0" <= c <= "9" or c == " " or c == "-" or c == "_" for c in data[1])
                                if not result:
                                    return JSONResponse(content={"denied":"unsupported characters"}, status_code=403)
                            else:
                                return JSONResponse(content={"denied":"too short username"}, status_code=403)
                            await cursor.execute("SELECT * FROM players WHERE LOWER(username) = %s OR email = %s",(data[1].lower(),data[3]))
                            result = await cursor.fetchone()
                            print("[+] Password hashing;", flush=True)
                            data[2] = await asyncio.to_thread(ph.hash, data[2])
                            print("Done!", flush=True)
                            print("[+] Player insertion;", flush=True)
                            code = secrets.token_hex(16)
                            await cursor.execute("INSERT INTO players (username,origname,password,email,code) VALUES(%s,%s,%s,%s,%s) ON CONFLICT DO NOTHING RETURNING id",(data[1],data[1],data[2],data[3],hashlib.sha256(code.encode()).hexdigest()))
                            print("Done!", flush=True)
                            pid = await cursor.fetchone()
                            if pid is None:
                                return JSONResponse(content={"error":"busy"}, status_code=409)
                            print("[+] Session insertion;", flush=True)
                            exists = ""
                            while not exists:
                                tokens = (secrets.token_hex(16),secrets.token_hex(16))
                                await cursor.execute("INSERT INTO sessions (id,key,time,pid,trusted) VALUES (%s,%s,%s,%s,TRUE) ON CONFLICT DO NOTHING",(hashlib.sha256(tokens[1].encode()).hexdigest(),hashlib.sha256(tokens[0].encode()).hexdigest(),datetime.datetime.now(),pid[0]))
                                exists = cursor.rowcount
                            print("Done!", flush=True)
                            print("[+] Preparing to sending message(writing to var);", flush=True)
                            msg = {
                                "from": "Delicious Valley <onboarding@resend.dev>",
                                "to": [data[3]],
                                "subject": "Verify your email - Delicious Valley",
                                "html": f'<p>Someone register account in Delicious Valley with your email adress and username "{data[1]}". If it was you, click here:</p>\n<a href=\"http://127.0.0.1:1260/verify/{code}\">Verify</a>'
                            }
                            print("Done!", flush=True)
                        else:
                            if len(data) < 2:
                                return JSONResponse(content={"error":"too few args"}, status_code=400)
                            await cursor.execute("SELECT pid,trusted,time FROM sessions WHERE id = %s",(hashlib.sha256(data[1].encode()).hexdigest(),))
                            result = await cursor.fetchone()
                            if not result is None or data[0] == "login":
                                if not result is None:
                                    if result[1]:
                                            pid = result[0]
                                            await cursor.execute("SELECT verifed FROM players WHERE id = %s",(pid,))
                                            result2 = await cursor.fetchone()
                                            if not result2[0]:
                                                return JSONResponse(content={"error":"email isn't verifed"}, status_code=403)
                                            await cursor.execute("SELECT trust_in FROM players WHERE id = %s",(result[0],))
                                            shelf_life = await cursor.fetchone()
                                            if (datetime.datetime.now()-result[2]).days > shelf_life[0]:
                                                await cursor.execute("DELETE FROM sessions WHERE id = %s",(hashlib.sha256(data[1].encode()).hexdigest(),))
                                                return JSONResponse(content={"error":"session isn't trusted in specifed time"}, status_code=403)
                                    else:
                                        return JSONResponse(content={"error":"session isn't trusted"}, status_code=403)
                                else:
                                    if data[0] != "login":
                                        return JSONResponse(content={"error":"session doesn't exist"}, status_code=400)
                            if data[0] == "delete":
                                if len(data) != 2:
                                    return JSONResponse(content={"error":f"too {"few" if len(data) < 2 else "many"} args"}, status_code=400)
                                await cursor.execute("DELETE FROM players WHERE id = %s",(pid,))
                                return JSONResponse(content=["ok"], status_code=200)
                            elif data[0] == "update":
                                if len(data) == 5:
                                    if data[3] == "username":
                                        parts = str(data[4]).split()
                                        data[4] = " ".join(parts)
                                        if len(str(data[4])) > 2:
                                            result = all("A" <= c <= "Z" or "a" <= c <= "z" or "0" <= c <= "9" or c == " " or c == "-" or c == "_" for c in data[4])
                                            if not result:
                                                return JSONResponse(content={"denied":"unsupported characters"}, status_code=403)
                                        else:
                                            return JSONResponse(content={"denied":"too short username"}, status_code=403)
                                        now = datetime.datetime.now()
                                        if now.month == 4 and now.day == 1:
                                            if type(data[2]) != str:
                                                return JSONResponse(content={"error":"session id/username must be str"}, status_code=409)
                                            if data[2] == "-ap":
                                                await cursor.execute("SELECT * FROM players WHERE username = %s",(data[4],))
                                                nick = await cursor.fetchone()
                                                if nick is None:
                                                    async with db.transaction():
                                                        await cursor.execute("UPDATE players SET username = %s WHERE id = %s",(data[4],pid))
                                                    return JSONResponse(content={"ok":"vacant"}, status_code=200)
                                                else:
                                                    return JSONResponse(content={"error":"busy"}, status_code=409)
                                            await cursor.execute("SELECT pid FROM sessions WHERE id = %s",(hashlib.sha256(data[2].encode()).hexdigest(),))
                                            npid = await cursor.fetchone()
                                            if not npid is None:
                                                if npid[0] == pid:
                                                    try:
                                                        async with db.transaction():
                                                            await cursor.execute("UPDATE players SET origname = %s WHERE id = %s",(data[4],pid))
                                                            await cursor.execute("UPDATE players SET username = %s WHERE id = %s",(data[4],pid))
                                                            return JSONResponse(content={"ok":"vacant"}, status_code=200)
                                                    except IntegrityError:
                                                        return JSONResponse(content={"error":"busy"}, status_code=409)
                                                else:
                                                    await cursor.execute("SELECT * FROM players WHERE username = %s",(data[4],))
                                                    nick = await cursor.fetchone()
                                                    if nick is None:
                                                        async with db.transaction():
                                                            await cursor.execute("UPDATE players SET username = %s WHERE id = %s",(data[4],npid[0]))
                                                        return JSONResponse(content={"ok":"vacant"}, status_code=200)
                                                    else:
                                                        return JSONResponse(content={"error":"busy"}, status_code=409)
                                            else:
                                                await cursor.execute("SELECT * FROM players WHERE username = %s",(data[4],))
                                                nick = await cursor.fetchone()
                                                if nick is None:
                                                    async with db.transaction():
                                                        await cursor.execute("UPDATE players SET username = %s WHERE username = %s",(data[4],data[2]))
                                                    return JSONResponse(content={"ok":"vacant"}, status_code=200)
                                                else:
                                                    return JSONResponse(content={"error":"busy"}, status_code=409)
                                        else:
                                            await cursor.execute("SELECT pid FROM sessions WHERE id = %s",(hashlib.sha256(data[2].encode()).hexdigest(),))
                                            npid = await cursor.fetchone()
                                            if not npid is None:
                                                if npid[0] == pid:
                                                    try:
                                                        async with db.transaction():
                                                            await cursor.execute("UPDATE players SET origname = %s WHERE id = %s",(data[4],pid))
                                                            await cursor.execute("UPDATE players SET username = %s WHERE id = %s",(data[4],pid))
                                                        return JSONResponse(content={"ok":"vacant"}, status_code=200)
                                                    except IntegrityError:
                                                        return JSONResponse(content={"error":"busy"}, status_code=409)
                                                else:
                                                    return JSONResponse(content={"denied":"tokens doesn't match"}, status_code=403)
                                            else:
                                                return JSONResponse(content={"error":"session doesn't exists"}, status_code=400)
                                    else:
                                        return JSONResponse(content={"error":f"too {"few" if len(data) < 5 else "many"} args"}, status_code=400)
                                elif len(data) == 4:
                                    if data[2] == "password":
                                        if type(data[3]) != str:
                                            return JSONResponse(content={"error":"password must be str"}, status_code=400)
                                        await cursor.execute("UPDATE players SET password = %s WHERE id = %s",(ph.hash(data[3]),pid))
                                        return JSONResponse(content=["ok"], status_code=200)
                                    elif data[2] == "email":
                                        if type(data[3]) != str:
                                            return JSONResponse(content={"error":"email must be str"}, status_code=400)
                                        try:
                                            email = validate_email(data[3],check_deliverability=False)
                                        except EmailNotValidError:
                                            return JSONResponse(content={"error":"Invalid email"}, status_code=400)
                                        data[3] = email.normalized
                                        token = secrets.token_hex(16)
                                        await cursor.execute("SELECT email FROM players WHERE id = %s",(pid,))
                                        lmail = await cursor.fetchone()
                                        await cursor.execute("UPDATE players SET email = %s,verifed = FALSE,lmail = %s,code = %s WHERE id = %s",(data[3],lmail[0],hashlib.sha256(token.encode()).hexdigest(),pid))
                                        res = await resend.Emails.send_async({
                                            "from": "Delicious Valley <onboarding@resend.dev>",
                                            "to": [data[3]],
                                            "subject": "Verify your email - Delicious Valley",
                                            "html": f"<p>Someone changed email in your DV account. If it was you, click here:</p>\n<a href=\"http://127.0.0.1:1260/verify/{token}\">Verify email</a>\n<a href=\"http://127.0.0.1:1260/cancel/{token}\">No, it's not me (return previous email)</a>"
                                        })
                                        return JSONResponse(content=["ok"], status_code=200)
                                    else:
                                        return JSONResponse(content={"error":"unknown property"}, status_code=400)
                                else:
                                    return JSONResponse(content={"error":"Invalid args number"}, status_code=400)
                            elif data[0] == "select":
                                if len(data) != 3:
                                    return JSONResponse(content={"error":f"too {"few" if len(data) < 3 else "many"} args"}, status_code=400)
                                if data[2] == "id":
                                    "#00AAEE"
                                    now = datetime.datetime.now()
                                    if now.month == 4 and now.day == 2:
                                        await cursor.execute("UPDATE players SET username = origname")
                                    return JSONResponse(content={"ok":pid}, status_code=200)
                                elif data[2] == "email":
                                    await cursor.execute("SELECT email FROM players WHERE id = %s",(pid,))
                                    return JSONResponse(content={"ok":(await cursor.fetchone())})
                                else:
                                    return JSONResponse(content={"error":"unknown property"}, status_code=400)
                            elif data[0] == "login":
                                if len(data) != 3:
                                    return JSONResponse(content={"error":f"too {"few" if len(data) < 3 else "many"} args"}, status_code=400)
                                times = verifers.get(request.client.host)
                                if times:
                                    if times[1] > 10:
                                        if (datetime.datetime.now()-times[0]).total_seconds() > 60:
                                            verifers[request.client.host] = [datetime.datetime.now(),1]
                                        else:
                                            return Response(headers={"Retry-After": f"{60-((datetime.datetime.now()-times[0]).total_seconds())}"}, status_code=429)
                                await cursor.execute("SELECT password,email,id FROM players WHERE LOWER(username) = %s OR LOWER(email) = %s",((data[1].lower(),)*2))
                                pshash = await cursor.fetchone()
                                try:
                                    if not pshash is None:
                                        if type(pshash[0]) == str and type(data[2]) == str:
                                            ph.verify(pshash[0],data[2])
                                        else:
                                            return JSONResponse(content={"error":"Invalid password"}, status_code=400)
                                        exists = ""
                                        while not exists:
                                            tokens = (secrets.token_hex(16),secrets.token_hex(16))
                                            await cursor.execute("INSERT INTO sessions (id,key,time,pid) VALUES (%s,%s,%s,%s) ON CONFLICT DO NOTHING",(hashlib.sha256(tokens[1].encode()).hexdigest(),hashlib.sha256(tokens[0].encode()).hexdigest(),datetime.datetime.now(),pshash[2]))
                                            exists = cursor.rowcount
                                        res = await resend.Emails.send_async({
                                            "from": "Delicious Valley <onboarding@resend.dev>",
                                            "to": [pshash[1]],
                                            "subject": "Someone logged in your DV account!",
                                            "html": f"<a href=\"http://127.0.0.1:1260/trust/{tokens[0]}\">Yes, it's me</a>\n<a href=\"http://127.0.0.1:1260/delete/{tokens[0]}\">No, it isn't me</a>"
                                        })
                                        return JSONResponse(content={"ok":tokens[1]}, status_code=200)
                                    else:
                                        return JSONResponse(content={"error":"user with this username doesn't exists"}, status_code=400)
                                except VerifyMismatchError:
                                        if times: 
                                            if times == verifers[request.client.host]: verifers[request.client.host][1] += 1
                                        else:
                                            verifers[request.client.host] = [datetime.datetime.now(),1]
                                        return JSONResponse(content={"error":"Invalid password"}, status_code=401)
                            else:
                                return JSONResponse(content={"error":"unknown command"}, status_code=400)
            if not msg is None:
                print("[+] Expectation to sending...", flush=True)
                res = await asyncio.wait_for(
                    resend.Emails.send_async(msg),
                    timeout=8.0
                )
                print("[+] Message sent!\nRegister finished.", flush=True)
                return JSONResponse(content={"ok":tokens[1]}, status_code=201)
@app.websocket("/{map}")
async def cfl(websocket: WebSocket, map: str):
        default = object()
        raw = websocket.headers.get("Authorization", default)
        if raw is default:
            await websocket.close(code=1008, reason="missing session id")
            return
        if type(raw) != str:
            await websocket.close(code=1008, reason="session id must be str")
            return
        if len(raw.split()) == 2:
            if raw.split()[0] != "Bearer":
                await websocket.close(code=1008, reason="Invalid session id format")
                return
            async with pool.connection() as db:
                async with db.transaction():
                    async with db.cursor() as cursor:
                        display = websocket.query_params.get("orient")
                        if display is None:
                            display = (1920,1080)
                        else:
                            display = display.split("x")
                            if len(display) != 2:
                                await websocket.close(code=1008, reason="Invalid orientation data format")
                                return
                            try:
                                display[0] = int(display[0])
                                display[1] = int(display[1])
                            except ValueError:
                                await websocket.close(code=1008, reason="Invalid orientation data format")
                                return
                        await cursor.execute("SELECT trusted,pid FROM sessions WHERE id = %s",(hashlib.sha256((raw.split()[1].encode())).hexdigest(),))
                        result = await cursor.fetchone()
                        if result is None:
                            await websocket.close(code=1008, reason="session doesn't exists")
                            return
                        if not result[0]:
                            await websocket.close(code=1008, reason="session isn't trusted")
                            return
                        await cursor.execute("SELECT origname,verifed FROM players WHERE id = %s",(result[1],))
                        name = await cursor.fetchone()
                        if name[1]:
                            name = name[0]
                        else:
                            await websocket.close(code=1008, reason="email's not verifed")
                            return
                        await cursor.execute("SELECT * FROM maps WHERE name = %s",(map,))
                        _Room = await cursor.fetchone()
                        if _Room is None:
                            await websocket.close(code=1008, reason="map doesn't exists")
                            return
                        await cursor.execute("SELECT poses FROM maps WHERE name = %s",(map,))
                        _Poses = await cursor.fetchone()
                        _Poses = _Poses[0]
                        connections.setdefault(map,{})
                        if not name in _Poses["house"]:
                            poses = websocket.query_params.get("poses")
                            if poses is None:
                                await websocket.close(code=1008, reason="poses is undefined")
                                return
                            poses = poses.split(",")
                            if len(poses) != 4:
                                await websocket.close(code=1008, reason="Invalid new poses's structure")
                                return
                            try:
                                poses[0] = int(poses[0])
                                poses[1] = int(poses[1])
                                poses[2] = int(poses[2])
                                poses[3] = int(poses[3])
                            except ValueError:
                                await websocket.close(code=1008, reason="Invalid new poses's structure")
                                return
                            _Poses["house"][name] = (poses[0],poses[1])
                            _Poses["trade"][name] = (poses[2],poses[3])
                            await cursor.execute("UPDATE maps SET poses = %s WHERE name = %s",(Jsonb(_Poses),map))
                            connections[map]["$"] = _Poses
                        if not connections[map].get("$"):
                            connections[map]["$"] = _Poses
                        await cursor.execute("SELECT username FROM players WHERE origname = %s",(name,))
                        n2n = await cursor.fetchone()
                        n2n = n2n[0]
                        connections[map][name] = {"websocket":websocket,"x":_Poses["house"][name][0],"y":_Poses["house"][name][1],"display":display,"name":n2n,"visiblity":_Poses}
                        await websocket.accept()
                        await cursor.execute("SELECT * FROM chat WHERE map = %s ORDER BY id DESC LIMIT 5",(map,))
                        last = await cursor.fetchall()
        else:
            await websocket.close(code=1008, reason="Invalid token format")
            return
        await websocket.send_json(last)
        for x in list(connections[map].keys()):
            if x in connections[map]:
                if connections[map][x]["websocket"] != websocket:
                    await connections[map][x]["websocket"].send_text(f"{n2n} connected")
        try:
            while True:
                data = await websocket.receive_json()
                if type(data) == list and len(data) > 1:
                    message = None
                    async with pool.connection() as db:
                        async with db.transaction():
                            async with db.cursor() as cursor:
                                if data[0] == "chat":
                                    if len(data) != 3:
                                        await websocket.send_json({"error":"Invalid format"})
                                        continue
                                    if data[1] == "send":
                                        await cursor.execute("INSERT INTO chat (message,map,owner) VALUES(%s,%s,%s)",(censor_text(data[2]),map,name))
                                        message = {"message":[name,censor_text(data[2])]}
                                    elif data[1] == "view":
                                        if type(data[2]) != int:
                                           await websocket.send_json({"error":"height must be integer"})
                                           continue 
                                        await cursor.execute("SELECT MAX(id) FROM chat WHERE map = %s",(map,))
                                        hgt = await cursor.fetchone()
                                        if hgt[0] is None:
                                            await websocket.send_json(None)
                                            continue
                                        else:
                                            hgt = hgt[0] - data[2]
                                        await cursor.execute("SELECT * FROM chat WHERE map = %s AND (id = %s OR id = %s-1 OR id = %s-2 OR id = %s-3 OR id = %s-4)",(map,hgt,hgt,hgt,hgt,hgt))
                                        chat = await cursor.fetchall()
                                        await websocket.send_json(chat) 
                                elif data[0] == "field":
                                    if len(data) != 3:
                                        await websocket.send_json({"error":"Invalid format"})
                                        continue
                                    if type(data[1]) != int or type(data[2]) != int:
                                        await websocket.send_json({"error":"Invalid format"})
                                        continue
                                    connections[map][name] = {"websocket":websocket,"x":data[1],"y":data[2],"display":display,"name":n2n}
                                    message = {name:[connections[map][name]["x"],connections[map][name]["y"]]}
                                elif data[0] == "orient":
                                    if len(data) != 2:
                                        await websocket.send_json({"error":"Invalid format"})
                                        continue
                                    if type(data[1]) == str:
                                        new_display = data[1].split("x")
                                        if new_display != []:
                                            if len(new_display) != 2:
                                                await websocket.send_json({"error":"Invalid format"})
                                                continue
                                            try:
                                                new_display[0] = int(new_display[0])
                                                new_display[1] = int(new_display[1])
                                            except ValueError:
                                                await websocket.send_json({"error":"Invalid format"})
                                                continue
                                            display = new_display
                                            connections[map][name] = {"websocket":websocket,"x":connections[map][name]["x"],"y":connections[map][name]["y"],"display":display,"name":n2n}
                                    else:
                                        await websocket.send_json({"error":"Invalid format"})
                                        continue
                    if not message is None:
                        for x in list(connections[map].keys()):
                            if x in connections[map]:
                                if x != "$":
                                    if connections[map][x]["websocket"] != websocket:
                                        await connections[map][x]["websocket"].send_json(message)
                        if message == {name:[connections[map][name]["x"],connections[map][name]["y"]]}:
                            houses = tuple(connections[map]["$"]["houses"].values())
                            owners = tuple(connections[map]["$"]["houses"].keys())
                            for i in range(len(houses)):
                                if abs(connections[map][name]["x"] - houses[i][0]) < display[0] and abs(connections[map][name]["y"] - houses[i][1]) < display[1]:
                                    await websocket.send_json({f"{owners[i]}'s house":(houses[i][0],houses[i][1])})
                            shops = tuple(connections[map]["$"]["trade"].values())
                            owners = tuple(connections[map]["$"]["trade"].keys())
                            for i in range(len(shops)):
                                if abs(connections[map][name]["x"] - shops[i][0]) < display[0] and abs(connections[map][name]["y"] - shops[i][1]) < display[1]:
                                    await websocket.send_json({f"{owners[i]}'s shop":(shops[i][0],shops[i][1])})
                else:
                    await websocket.send_json({"error":"Invalid format"})                  
        except WebSocketDisconnect:
            if map in connections:
                if name in connections[map]:
                    del connections[map][name]
                for x in list(connections[map].keys()):
                    if x in connections[map]:
                        if x != "$":
                            if connections[map][x]["websocket"] != websocket:
                                await connections[map][x]["websocket"].send_text(f"{n2n} disconnected")
@app.post("/map")
async def maps(data: list = Body(...)):
    if type(data) == list and len(data) > 1:
        async with pool.connection() as db:
            async with db.transaction():
                async with db.cursor() as cursor:
                    if data[0] != "select":
                        await cursor.execute("SELECT pid,trusted,time FROM sessions WHERE id = %s",(hashlib.sha256(data[1].encode()).hexdigest(),))
                        result = await cursor.fetchone()
                        if not result is None:
                            if result[1]:
                                pid = result[0]
                                await cursor.execute("SELECT verifed FROM players WHERE id = %s",(pid,))
                                result2 = await cursor.fetchone()
                                if not result2[0]:
                                    return JSONResponse(content={"error":"email isn't verifed"}, status_code=403)
                                await cursor.execute("SELECT trust_in FROM players WHERE id = %s",(pid,))
                                shelf_life = await cursor.fetchone()
                                if (datetime.datetime.now()-result[2]).days > shelf_life[0]:
                                    await cursor.execute("DELETE FROM sessions WHERE id = %s",(hashlib.sha256(data[1].encode()).hexdigest(),))
                                    return JSONResponse(content={"error":"session isn't trusted in specifed time"}, status_code=403)
                                await cursor.execute("SELECT origname FROM players WHERE id = %s",(pid,))
                                name = await cursor.fetchone()
                                name = name[0]
                        else:
                            return JSONResponse(content={"error":"session doesn't exist"}, status_code=400)
                    if data[0] == "create":
                        if 3 <= len(data) <= 4:
                            data[2] = " ".join(str(data[2]).split())
                            if len(data[2]) < 4:
                                return JSONResponse(content={"error":"too short mapname"}, status_code=400)
                            if not all("A" <= c <= "Z" or "a" <= c <= "z" or "0" <= c <= "9" or c == " " or c == "-" or c == "+" or c == "!" for c in data[2]):
                                return JSONResponse(content={"error":"unsupported characters"}, status_code=400)
                            while True:
                                token = secrets.token_hex(16)
                                await cursor.execute("INSERT INTO maps(name,owner,token,descript) VALUES(%s,%s,%s,%s) ON CONFLICT(token) DO NOTHING",(data[2],name,hashlib.sha256(token.encode()).hexdigest(),data[3] if len(data) == 4 else None))
                                if cursor.rowcount:
                                    break
                            return JSONResponse(content=["ok"], status_code=201)
                        else:
                            return JSONResponse(content={"error":f"too {"few" if len(data) < 3 else "many"} args"}, status_code=400)
                    elif data[0] == "delete":
                        if len(data) == 3:
                            await cursor.execute("DELETE FROM maps WHERE name = %s AND owner = %s",(data[2],name))
                            if cursor.rowcount:
                                return JSONResponse(content=["ok"], status_code=200)
                            else:
                                return JSONResponse(content={"error":"map doesn't exist"}, status_code=400)
                        else:
                            return JSONResponse(content={"error":f"too {"few" if len(data) < 3 else "many"} args"}, status_code=400)
                    elif data[0] == "ushare":
                        if len(data) == 3:
                            if has_profanity(str(data[2])):
                                return JSONResponse(content={"denied":"uncensored mapname"}, status_code=403)
                            await cursor.execute("SELECT * FROM maps WHERE name = %s AND owner = %s",(data[2],name))
                            map = await cursor.fetchone()
                            if not map:
                                return JSONResponse(content={"error":"map doesn't exist"}, status_code=400)
                            try:
                                await cursor.execute("UPDATE maps SET shared = NOT shared WHERE name = %s AND owner = %s",(data[2],name))
                            except IntegrityError:
                                return JSONResponse(content={"error":"busy"}, status_code=409)
                            return JSONResponse(content=["ok"], status_code=200)
                        else:
                            return JSONResponse(content={"error":f"too {"few" if len(data) < 3 else "many"} args"}, status_code=400)
                    elif data[0] == "select":
                        # if len(data) == 3
                        # return JSONResponse((await (await cursor.execute("SELECT * FROM maps WHERE name = %s",(data[1],))).fetchone()))
                        pass
                    else:
                        return JSONResponse(content={"error": "unknown command"}, status_code=400)
@app.get("/profile/{username}")
async def profile(username: str, mode: Literal["auto","name","id"] = "auto"):
    match mode:
        case "auto":
            try:
                async with pool.connection() as db:
                    async with db.cursor() as cursor:
                        await cursor.execute("SELECT yt,comments,skin,username FROM players WHERE id = %s",(int(username),))
                        result = await cursor.fetchone()
            except ValueError:
                async with pool.connection() as db:
                    async with db.cursor() as cursor:
                        await cursor.execute("SELECT yt,comments,skin,id FROM players WHERE LOWER(username) = %s",(username.lower(),))
                        result = await cursor.fetchone()
        case "name":
            async with pool.connection() as db:
                async with db.cursor() as cursor:
                    await cursor.execute("SELECT yt,comments,skin,id FROM players WHERE LOWER(username) = %s",(username.lower(),))
                    result = await cursor.fetchone()
        case _:
            try:
                async with pool.connection() as db:
                    async with db.cursor() as cursor:
                        await cursor.execute("SELECT yt,comments,skin,username FROM players WHERE id = %s",(int(username),))
                        result = await cursor.fetchone()
            except ValueError:
                return Response(status_code=422)
    return JSONResponse(content=result,
        headers={
            "Access-Control-Allow-Origin": "*",
            "Access-Control-Allow-Methods": "GET, OPTIONS",
            "Access-Control-Allow-Headers": "*",
        }, status_code=200 if result else 404)
@app.get("/trust/{id}")
async def trstpage(id: str):
    return FileResponse("stage.html", media_type="text/html")
@app.get("/delete/{id}")
async def delpage(id: str):
    return FileResponse("stage.html", media_type="text/html")
@app.get("/verify/{id}")
async def mailpage(id: str):
    return FileResponse("stage.html", media_type="text/html")
@app.get("/cancel/{id}")
async def lmailpage(id: str):
    return FileResponse("stage.html", media_type="text/html")
@app.post("/trust/{id}")
async def trust(id: str):
    id = hashlib.sha256(id.encode()).hexdigest()
    async with pool.connection() as db:
        async with db.cursor() as cursor:
            await cursor.execute("SELECT trusted,time,pid FROM sessions WHERE key = %s",(id,))
            result = await cursor.fetchone()
            if result is None:
                return Response(content="Session doesn't exists.",
                    headers={
                    "Access-Control-Allow-Origin": "*",
                    "Access-Control-Allow-Methods": "OPTIONS, POST",
                    "Access-Control-Allow-Headers": "*",
                })
            elif result[0]:
                return Response(content="Session's already trusted.",
                    headers={
                    "Access-Control-Allow-Origin": "*",
                    "Access-Control-Allow-Methods": "OPTIONS, POST",
                    "Access-Control-Allow-Headers": "*",
                })
            elif not result[0]:
                await cursor.execute("SELECT trust_in FROM players WHERE id = %s",(result[2],))
                shelf_life = await cursor.fetchone()
                if (datetime.datetime.now()-result[1]).days > shelf_life[0]:
                    await cursor.execute("DELETE FROM sessions WHERE key = %s",(id,))
                    return Response(content="Session isn't trusted in specifed time. Session been deleted.",
                        headers={
                        "Access-Control-Allow-Origin": "*",
                        "Access-Control-Allow-Methods": "OPTIONS, POST",
                        "Access-Control-Allow-Headers": "*",
                    })
                else:
                    await cursor.execute("UPDATE sessions SET trusted = TRUE WHERE key = %s",(id,))
                    return Response(content="Session successfly trusted.",
                    headers={
                    "Access-Control-Allow-Origin": "*",
                    "Access-Control-Allow-Methods": "OPTIONS, POST",
                    "Access-Control-Allow-Headers": "*",
                })
@app.post("/delete/{id}")
async def delete(id: str):
    id = hashlib.sha256(id.encode()).hexdigest()
    async with pool.connection() as db:
        async with db.cursor() as cursor:
            await cursor.execute("DELETE FROM sessions WHERE key = %s",(id,))
            if cursor.rowcount == 0:
                return Response(content="Session doesn't exists.",
                    headers={
                    "Access-Control-Allow-Origin": "*",
                    "Access-Control-Allow-Methods": "OPTIONS, POST",
                    "Access-Control-Allow-Headers": "*",
                })
            else:
                return Response(content="Session successfly deleted.",
                    headers={
                    "Access-Control-Allow-Origin": "*",
                    "Access-Control-Allow-Methods": "OPTIONS, POST",
                    "Access-Control-Allow-Headers": "*",
                })
@app.post("/verify/{id}")
async def verify(id: str):
    id = hashlib.sha256(id.encode()).hexdigest()
    async with pool.connection() as db:
        async with db.cursor() as cursor:
            await cursor.execute("UPDATE players SET verifed = TRUE,code = NULL WHERE code = %s",(id,))
            if cursor.rowcount == 0:
                return Response(content="Verification code isn't working.",
                    headers={
                    "Access-Control-Allow-Origin": "*",
                    "Access-Control-Allow-Methods": "OPTIONS, POST",
                    "Access-Control-Allow-Headers": "*",
                })
            else:
                return Response(content="Email verifed.",
                    headers={
                    "Access-Control-Allow-Origin": "*",
                    "Access-Control-Allow-Methods": "OPTIONS, POST",
                    "Access-Control-Allow-Headers": "*",
                })
@app.post("/cancel/{id}")
async def cancel(id: str):
    id = hashlib.sha256(id.encode()).hexdigest()
    async with pool.connection() as db:
        async with db.cursor() as cursor:
            await cursor.execute("UPDATE players SET verifed = TRUE,code = NULL,email = lmail,lmail = NULL WHERE code = %s",(id,))
            if cursor.rowcount == 0:
                return Response(content="Verification/cancelling code isn't working.",
                    headers={
                    "Access-Control-Allow-Origin": "*",
                    "Access-Control-Allow-Methods": "OPTIONS, POST",
                    "Access-Control-Allow-Headers": "*",
                })
            else:
                return Response(content="Email returned.",
                    headers={
                    "Access-Control-Allow-Origin": "*",
                    "Access-Control-Allow-Methods": "OPTIONS, POST",
                    "Access-Control-Allow-Headers": "*",
                })
@app.get("/session/{id}")
async def session(id: str):
    id = hashlib.sha256(id.encode()).hexdigest()
    async with pool.connection() as db:
        async with db.cursor() as cursor:
            await cursor.execute("SELECT trusted,time,pid FROM sessions WHERE key = %s",(id,))
            result = await cursor.fetchone()
            if result is None:
                return "Session doesn't exists."
            elif result[0]:
                return "Session's trusted."
            elif not result[0]:
                await cursor.execute("SELECT trust_in FROM players WHERE id = %s",(result[2],))
                shelf_life = await cursor.fetchone()
                if (datetime.datetime.now()-result[1]).days > shelf_life[0]:
                    await cursor.execute("DELETE FROM sessions WHERE key = %s",(id,))
                    return "Session isn't trusted in specifed time. Session been deleted."
                else:
                    return "Session isn't trusted."
@app.get("/favicon.ico")
async def favicon():
    return FileResponse("gear.ico", media_type="image/x-icon")
@app.get("/gear.svg")
async def svg():
    return FileResponse("gear.svg", media_type="image/svg+xml")
@app.get("/krolyash.svg")
async def svg():
    return FileResponse("krolyash.svg", media_type="image/svg+xml")
@app.api_route("/{path:path}", methods=["GET", "POST", "PUT", "DELETE", "PATCH"])
async def route():
    stages = ("Looking for something?","There's nothing for see...","Nothing is hidden","It's wrong dimension!","Why you here?","Hide N Seek...?")
    html = """
        <!DOCTYPE html>
        <html lang="en">
        <head>
            <meta charset="UTF-8">
            <meta name="viewport" content="width=device-width, initial-scale=1.0">
            <style>
                body{margin:0;height:100vh;overflow:hidden;font-family:Arial, Helvetica, sans-serif;color:grey;-webkit-text-stroke:2.5px grey;font-size:40px;text-align:center;background:linear-gradient(#5f5f5f,black);}
                img{position:absolute;left:0;translate:-25%;rotate:45deg;width:380px;height:auto;}
                h1{margin:0;padding-top:20px;position:absolute;top:75vh;width:100%}
            </style>
            <title>{{ title }}</title>
        </head>
        <body>
            <img src="/krolyash.svg">
            <h1>{{ main }}</h1>
            <!--I'm here, because geaxaefell working.<br>...and ready pay me moneys for this.<br>But stop...i'm just image...because this, geaxaefell may get here...-->
        </body>
        </html>
    """
    return Response(Template(html).render(title=stages[random.randint(0,3)],main=stages[random.randint(0,5)]), media_type="text/html")
if __name__ == "__main__":
    import uvicorn
    uvicorn.run("main:app", host="0.0.0.0", port=1260)