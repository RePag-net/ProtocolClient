/******************************************************************************
MIT License

Copyright(c) 2025 René Pagel

Filename: Cryptography.cpp
For more information see https://github.com/RePag-net/ProtocolClient

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files(the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and /or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions :

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT.IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
******************************************************************************/
#include "HProtocolClient.h"
//------------------------------------------------------------------------------------------------------------------------------------------
char* __vectorcall Codieren(STSchlussel_Klein& stSchlussel_Klein)
{
	stSchlussel_Klein.lKontrolle = 0;
	switch(stSchlussel_Klein.stSchlussel.ucVerfahren){
		case  50 : return Code_52(stSchlussel_Klein);
		case  51 : return Code_50(stSchlussel_Klein);
		case  52 : return Code_53(stSchlussel_Klein);
		case  53 : return Code_51(stSchlussel_Klein);
		case  54 : return Code_50(stSchlussel_Klein);
		case  55 : return Code_51(stSchlussel_Klein);
		case  56 : return Code_52(stSchlussel_Klein);
		case  57 : return Code_53(stSchlussel_Klein);
		case  58 : return Code_50(stSchlussel_Klein);
		case  59 : return Code_51(stSchlussel_Klein);
		case  60 : return Code_52(stSchlussel_Klein);
		case  61 : return Code_53(stSchlussel_Klein);
		case  62 : return Code_50(stSchlussel_Klein);
		case  63 : return Code_51(stSchlussel_Klein);
		case  64 : return Code_52(stSchlussel_Klein);
		case  65 : return Code_53(stSchlussel_Klein);
		case  66 : return Code_50(stSchlussel_Klein);
		case  67 : return Code_51(stSchlussel_Klein);
		case  68 : return Code_52(stSchlussel_Klein);
		case  69 : return Code_53(stSchlussel_Klein);
	}
	return NULL;
}
//------------------------------------------------------------------------------------------------------------------------------------------
inline void __vectorcall Modus(STSchlussel_Klein& stSchlussel_Klein, char* cSchlussel, unsigned short& usSchlusselPosition, unsigned short usSchlusselGrosse)
{
	BYTE ucPaket = 0; short sx; BYTE ucPaketGrosse = 2; BYTE uc;
	BYTE ucRest = stSchlussel_Klein.usBytes - (stSchlussel_Klein.usBytes / ucPaketGrosse) * ucPaketGrosse;

	if(!stSchlussel_Klein.bVerschlusseln){
		usSchlusselPosition = stSchlussel_Klein.usBytes - (stSchlussel_Klein.usBytes / usSchlusselGrosse) * usSchlusselGrosse;
		for(sx = stSchlussel_Klein.usBytes - 1; sx >= stSchlussel_Klein.usBytes - ucRest; sx--)
				(stSchlussel_Klein.pcDaten)[sx] = (stSchlussel_Klein.pcDaten)[sx] - cSchlussel[--usSchlusselPosition];
		sx = stSchlussel_Klein.usBytes - ucRest;
		for(uc = 0; uc < ucRest; uc++)
				(stSchlussel_Klein.pcDaten)[sx + uc] = (stSchlussel_Klein.pcDaten)[sx + uc] ^ (stSchlussel_Klein.pcDaten)[sx - uc - 1];
		for(sx = stSchlussel_Klein.usBytes - 1 - ucRest; sx >= 0; sx--){
				if(usSchlusselPosition == 0) usSchlusselPosition = usSchlusselGrosse;
				(stSchlussel_Klein.pcDaten)[sx] = (stSchlussel_Klein.pcDaten)[sx] - cSchlussel[--usSchlusselPosition];
				if(ucPaket++ == ucPaketGrosse - 1){ ucPaket = 0;
					if(sx >= ucPaketGrosse){
						for(uc = 0; uc < ucPaketGrosse; uc++)
							(stSchlussel_Klein.pcDaten)[sx + uc] = (stSchlussel_Klein.pcDaten)[sx + uc] ^ (stSchlussel_Klein.pcDaten)[sx - uc - 1];
					}
				}
		}
	}
	else{ 
		usSchlusselPosition = 0;
		for(sx = 0; sx < stSchlussel_Klein.usBytes; sx++){
				if(usSchlusselPosition == usSchlusselGrosse) usSchlusselPosition = 0;
				(stSchlussel_Klein.pcDaten)[sx] = (stSchlussel_Klein.pcDaten)[sx] + cSchlussel[usSchlusselPosition++];
				if(ucPaket++ == ucPaketGrosse - 1){ ucPaket = 0;
					if(stSchlussel_Klein.usBytes > sx + ucPaketGrosse){
						for(uc = 0; uc < ucPaketGrosse; uc++)
							(stSchlussel_Klein.pcDaten)[sx + uc + 1] = (stSchlussel_Klein.pcDaten)[sx + uc + 1] ^ (stSchlussel_Klein.pcDaten)[sx - uc];
					}
					else{ for(uc = 0; uc < ucRest; uc++)
									(stSchlussel_Klein.pcDaten)[sx + uc + 1] = (stSchlussel_Klein.pcDaten)[sx + uc + 1] ^ (stSchlussel_Klein.pcDaten)[sx - uc];
					}
				}
		}
	}
}
//------------------------------------------------------------------------------------------------------------------------------------------
inline char* __vectorcall Code_50(STSchlussel_Klein& stSchlussel_Klein)
{
  if(stSchlussel_Klein.pcDaten != NULL){
		char c16Schlussel[16]; USHORT usSchlusselPosition;
		MemCopy(c16Schlussel, stSchlussel_Klein.stSchlussel.vbSchlussel, 16);

		if(!stSchlussel_Klein.bVerschlusseln){
			Modus(stSchlussel_Klein, c16Schlussel, usSchlusselPosition, 16);
			usSchlusselPosition = 0;
			for(char cx = 0; cx < stSchlussel_Klein.usBytes; cx++){
				if(usSchlusselPosition == 16) usSchlusselPosition = 0;
				stSchlussel_Klein.pcDaten[cx] -= c16Schlussel[usSchlusselPosition++];
				stSchlussel_Klein.lKontrolle += stSchlussel_Klein.pcDaten[cx];
			}
		}
		else{ 
			usSchlusselPosition = 0;
			for(char cx = 0; cx < stSchlussel_Klein.usBytes; cx++){
				if(usSchlusselPosition == 16) usSchlusselPosition = 0;
				stSchlussel_Klein.lKontrolle += stSchlussel_Klein.pcDaten[cx];
				stSchlussel_Klein.pcDaten[cx] += c16Schlussel[usSchlusselPosition++];
			}
			Modus(stSchlussel_Klein, c16Schlussel, usSchlusselPosition, 16);
		}
  }
  else return NULL;
  return stSchlussel_Klein.pcDaten;
}
//------------------------------------------------------------------------------------------------------------------------------------------
inline char* __vectorcall Code_51(STSchlussel_Klein& stSchlussel_Klein)
{
	if(stSchlussel_Klein.pcDaten != NULL){
		char c16Schlussel[16]; USHORT usSchlusselPosition;
		MemCopy(c16Schlussel, stSchlussel_Klein.stSchlussel.vbSchlussel, 16);

		if(!stSchlussel_Klein.bVerschlusseln){
			Modus(stSchlussel_Klein, c16Schlussel, usSchlusselPosition, 16);
			usSchlusselPosition = 0;
			for(char cx = 0; cx < stSchlussel_Klein.usBytes; cx++){
				if(usSchlusselPosition == 16) usSchlusselPosition = 0;
				stSchlussel_Klein.pcDaten[cx] += c16Schlussel[usSchlusselPosition++];
				stSchlussel_Klein.lKontrolle += stSchlussel_Klein.pcDaten[cx];
			}
		}
		else{
			usSchlusselPosition = 0;
			for(char cx = 0; cx < stSchlussel_Klein.usBytes; cx++){
				if(usSchlusselPosition == 16) usSchlusselPosition = 0;
				stSchlussel_Klein.lKontrolle += stSchlussel_Klein.pcDaten[cx];
				stSchlussel_Klein.pcDaten[cx] -= c16Schlussel[usSchlusselPosition++];
			}
			Modus(stSchlussel_Klein, c16Schlussel, usSchlusselPosition, 16);
		}
	}
	else return NULL;
	return stSchlussel_Klein.pcDaten;
}
//------------------------------------------------------------------------------------------------------------------------------------------
inline char* __vectorcall Code_52(STSchlussel_Klein& stSchlussel_Klein)
{
	if(stSchlussel_Klein.pcDaten != NULL){
		char c16Schlussel[16]; USHORT usSchlusselPosition; VMBLOCK vbBuffer = VMBlock(stSchlussel_Klein.usBytes);
		MemCopy(c16Schlussel, stSchlussel_Klein.stSchlussel.vbSchlussel, 16);

		if(!stSchlussel_Klein.bVerschlusseln){
			Modus(stSchlussel_Klein, c16Schlussel, usSchlusselPosition, 16);
			usSchlusselPosition = 0;
			MemCopy(vbBuffer, stSchlussel_Klein.pcDaten, stSchlussel_Klein.usBytes);
			for(char cx = 0; cx < stSchlussel_Klein.usBytes; cx++){
				if(usSchlusselPosition == 16) usSchlusselPosition = 0;
				stSchlussel_Klein.pcDaten[stSchlussel_Klein.usBytes-cx-1] = vbBuffer[cx] - c16Schlussel[usSchlusselPosition++];
				stSchlussel_Klein.lKontrolle += stSchlussel_Klein.pcDaten[stSchlussel_Klein.usBytes - cx - 1];
			}
		}
		else{ 
			usSchlusselPosition = 0;
			MemCopy(vbBuffer, stSchlussel_Klein.pcDaten, stSchlussel_Klein.usBytes);
			for(char cx = 0; cx < stSchlussel_Klein.usBytes; cx++){
				if(usSchlusselPosition == 16) usSchlusselPosition = 0;
				stSchlussel_Klein.lKontrolle += stSchlussel_Klein.pcDaten[cx];
				stSchlussel_Klein.pcDaten[cx] = vbBuffer[stSchlussel_Klein.usBytes-cx-1] + c16Schlussel[usSchlusselPosition++];
			}
			Modus(stSchlussel_Klein, c16Schlussel, usSchlusselPosition, 16);
		}
		VMFrei(vbBuffer);
	}
	else return NULL;
	return stSchlussel_Klein.pcDaten;
}
//------------------------------------------------------------------------------------------------------------------------------------------
inline char* __vectorcall Code_53(STSchlussel_Klein& stSchlussel_Klein)
{
	if(stSchlussel_Klein.pcDaten != NULL){ 
		char c16Schlussel[16]; USHORT usSchlusselPosition; VMBLOCK vbBuffer = VMBlock(stSchlussel_Klein.usBytes);
		MemCopy(c16Schlussel, stSchlussel_Klein.stSchlussel.vbSchlussel, 16);

		if(!stSchlussel_Klein.bVerschlusseln){
			Modus(stSchlussel_Klein, c16Schlussel, usSchlusselPosition, 16);
			usSchlusselPosition = 0;
			MemCopy(vbBuffer, stSchlussel_Klein.pcDaten, stSchlussel_Klein.usBytes);
			for(char cx = 0; cx < stSchlussel_Klein.usBytes; cx++){
				if(usSchlusselPosition == 16) usSchlusselPosition = 0;
				stSchlussel_Klein.pcDaten[stSchlussel_Klein.usBytes-cx-1] = vbBuffer[cx] + c16Schlussel[usSchlusselPosition++];
				stSchlussel_Klein.lKontrolle += stSchlussel_Klein.pcDaten[stSchlussel_Klein.usBytes-cx-1];
			}
		}
		else{ 
			usSchlusselPosition = 0;
			MemCopy(vbBuffer, stSchlussel_Klein.pcDaten, stSchlussel_Klein.usBytes);
			for(char cx = 0; cx < stSchlussel_Klein.usBytes; cx++){
				if(usSchlusselPosition == 16) usSchlusselPosition = 0;
				stSchlussel_Klein.lKontrolle += stSchlussel_Klein.pcDaten[cx];
				stSchlussel_Klein.pcDaten[cx] = vbBuffer[stSchlussel_Klein.usBytes-cx-1] - c16Schlussel[usSchlusselPosition++];
			}
			Modus(stSchlussel_Klein, c16Schlussel, usSchlusselPosition, 16);
		}
		VMFrei(vbBuffer);
	}
	else return NULL;
	return stSchlussel_Klein.pcDaten;
}
//------------------------------------------------------------------------------------------------------------------------------------------
void __vectorcall ErstellSchlussel(STSchlusselFeile& stSchlusselFeile)
{
 switch(stSchlusselFeile.pstSchlussel->ucVerfahren){
     case 50                 : ErstellSchlussel_50(stSchlusselFeile); break;
     case 51                 : ErstellSchlussel_51(stSchlusselFeile); break;
     case 52                 : ErstellSchlussel_52(stSchlusselFeile); break;
     case 53                 : ErstellSchlussel_53(stSchlusselFeile); break;
     case 54                 : ErstellSchlussel_54(stSchlusselFeile); break;
     case 55                 : ErstellSchlussel_55(stSchlusselFeile); break;
     case 56								 : ErstellSchlussel_56(stSchlusselFeile); break;
     case 57								 : ErstellSchlussel_57(stSchlusselFeile); break;
     case 58								 : ErstellSchlussel_58(stSchlusselFeile); break;
     case 59								 : ErstellSchlussel_59(stSchlusselFeile); break;
     case 60								 : ErstellSchlussel_60(stSchlusselFeile); break;
     case 61								 : ErstellSchlussel_61(stSchlusselFeile); break;
     case 62								 : ErstellSchlussel_62(stSchlusselFeile); break;
     case 63								 : ErstellSchlussel_63(stSchlusselFeile); break;
     case 64								 : ErstellSchlussel_64(stSchlusselFeile); break;
     case 65								 : ErstellSchlussel_65(stSchlusselFeile); break;
     case 66								 : ErstellSchlussel_66(stSchlusselFeile); break;
     case 67								 : ErstellSchlussel_67(stSchlusselFeile); break;
     case 68								 : ErstellSchlussel_68(stSchlusselFeile); break;
     case 69								 : ErstellSchlussel_69(stSchlusselFeile); break;
 }
}
//------------------------------------------------------------------------------------------------------------------------------------------
inline void __vectorcall ErstellSchlussel_50(STSchlusselFeile& stSchlusselFeile)
{
 char c; long long llZahl;
 llZahl = 8356925692647902581 - stSchlusselFeile.llZufall;
 for(c = 0; c < 8; c++) stSchlusselFeile.pstSchlussel->vbSchlussel[c] = ((char*)&llZahl)[7-c];
 llZahl >>= 1;
 llZahl += stSchlusselFeile.llZufall;
 for(c = 8; c < 16; c++) stSchlusselFeile.pstSchlussel->vbSchlussel[c] = ((char*)&llZahl)[15-c];
}
//------------------------------------------------------------------------------------------------------------------------------------------
inline void __vectorcall ErstellSchlussel_51(STSchlusselFeile& stSchlusselFeile)
{
 char c; long long llZahl;
 llZahl = -1753458025387272490 + stSchlusselFeile.llZufall;
 for(c = 0; c < 8; c++) stSchlusselFeile.pstSchlussel->vbSchlussel[c] = ((char*)&llZahl)[7-c];
 llZahl >>= 3;
 llZahl += stSchlusselFeile.llZufall;
 for(c = 8; c < 16; c++) stSchlusselFeile.pstSchlussel->vbSchlussel[c] = ((char*)&llZahl)[15-c];
}
//------------------------------------------------------------------------------------------------------------------------------------------
inline void __vectorcall ErstellSchlussel_52(STSchlusselFeile& stSchlusselFeile)
{
 char c; long long llZahl;
 llZahl = 3463256728903353455 + stSchlusselFeile.llZufall;
 for(c = 0; c < 8; c++) stSchlusselFeile.pstSchlussel->vbSchlussel[c] = ((char*)&llZahl)[7-c];
 llZahl >>= 2;
 llZahl -= stSchlusselFeile.llZufall;
 for(c = 8; c < 16; c++) stSchlusselFeile.pstSchlussel->vbSchlussel[c] = ((char*)&llZahl)[15-c];
}
//------------------------------------------------------------------------------------------------------------------------------------------
inline void __vectorcall ErstellSchlussel_53(STSchlusselFeile& stSchlusselFeile)
{
 char c; long long llZahl;
 llZahl = -2053285452654438909 - stSchlusselFeile.llZufall;
 for(c = 0; c < 8; c++) stSchlusselFeile.pstSchlussel->vbSchlussel[c] = ((char*)&llZahl)[7-c];
 llZahl >>= 1;
 llZahl += stSchlusselFeile.llZufall;
 for(c = 8; c < 16; c++) stSchlusselFeile.pstSchlussel->vbSchlussel[c] = ((char*)&llZahl)[15-c];
}
//------------------------------------------------------------------------------------------------------------------------------------------
inline void __vectorcall ErstellSchlussel_54(STSchlusselFeile& stSchlusselFeile)
{
 char c; long long llZahl;
 llZahl = 2744587287035432859 + stSchlusselFeile.llZufall;
 for(c = 0; c < 8; c++) stSchlusselFeile.pstSchlussel->vbSchlussel[c] = ((char*)&llZahl)[7-c];
 llZahl >>= 3;
 llZahl += stSchlusselFeile.llZufall;
 for(c = 8; c < 16; c++) stSchlusselFeile.pstSchlussel->vbSchlussel[c] = ((char*)&llZahl)[15-c];
}
//------------------------------------------------------------------------------------------------------------------------------------------
inline void __vectorcall ErstellSchlussel_55(STSchlusselFeile& stSchlusselFeile)
{
 char c; long long llZahl;
 llZahl = 2334457892025678936 - stSchlusselFeile.llZufall;
 for(c = 0; c < 8; c++) stSchlusselFeile.pstSchlussel->vbSchlussel[c] = ((char*)&llZahl)[7-c];
 llZahl >>= 2;
 llZahl -= stSchlusselFeile.llZufall;
 for(c = 8; c < 16; c++) stSchlusselFeile.pstSchlussel->vbSchlussel[c] = ((char*)&llZahl)[15-c];
}
//------------------------------------------------------------------------------------------------------------------------------------------
inline void __vectorcall ErstellSchlussel_56(STSchlusselFeile& stSchlusselFeile)
{
 char c; long long llZahl;
 llZahl = -2009652799533778064 + stSchlusselFeile.llZufall;
 for(c = 0; c < 8; c++) stSchlusselFeile.pstSchlussel->vbSchlussel[c] = ((char*)&llZahl)[7-c];
 llZahl >>= 1;
 llZahl -= stSchlusselFeile.llZufall;
 for(c = 8; c < 16; c++) stSchlusselFeile.pstSchlussel->vbSchlussel[c] = ((char*)&llZahl)[15-c];
}
//------------------------------------------------------------------------------------------------------------------------------------------
inline void __vectorcall ErstellSchlussel_57(STSchlusselFeile& stSchlusselFeile)
{
 char c; long long llZahl;
 llZahl = 1875434885590135359 + stSchlusselFeile.llZufall;
 for(c = 0; c < 8; c++) stSchlusselFeile.pstSchlussel->vbSchlussel[c] = ((char*)&llZahl)[7-c];
 llZahl >>= 3;
 llZahl += stSchlusselFeile.llZufall;
 for(c = 8; c < 16; c++) stSchlusselFeile.pstSchlussel->vbSchlussel[c] = ((char*)&llZahl)[15-c];
}
//------------------------------------------------------------------------------------------------------------------------------------------
inline void __vectorcall ErstellSchlussel_58(STSchlusselFeile& stSchlusselFeile)
{
 char c; long long llZahl;
 llZahl = -1088746577523650912 + stSchlusselFeile.llZufall;
 for(c = 0; c < 8; c++) stSchlusselFeile.pstSchlussel->vbSchlussel[c] = ((char*)&llZahl)[7-c];
 llZahl >>= 2;
 llZahl += stSchlusselFeile.llZufall;
 for(c = 8; c < 16; c++) stSchlusselFeile.pstSchlussel->vbSchlussel[c] = ((char*)&llZahl)[15-c];
}
//------------------------------------------------------------------------------------------------------------------------------------------
inline void __vectorcall ErstellSchlussel_59(STSchlusselFeile& stSchlusselFeile)
{
 char c; long long llZahl;
 llZahl = -1153458370013838552 - stSchlusselFeile.llZufall;
 for(c = 0; c < 8; c++) stSchlusselFeile.pstSchlussel->vbSchlussel[c] = ((char*)&llZahl)[7-c];
 llZahl >>= 1;
 llZahl += stSchlusselFeile.llZufall;
 for(c = 8; c < 16; c++) stSchlusselFeile.pstSchlussel->vbSchlussel[c] = ((char*)&llZahl)[15-c];
}
//------------------------------------------------------------------------------------------------------------------------------------------
inline void __vectorcall ErstellSchlussel_60(STSchlusselFeile& stSchlusselFeile)
{
 char c; long long llZahl;
 llZahl = 3458763027248833243 + stSchlusselFeile.llZufall;
 for(c = 0; c < 8; c++) stSchlusselFeile.pstSchlussel->vbSchlussel[c] = ((char*)&llZahl)[7-c];
 llZahl >>= 3;
 llZahl -= stSchlusselFeile.llZufall;
 for(c = 8; c < 16; c++) stSchlusselFeile.pstSchlussel->vbSchlussel[c] = ((char*)&llZahl)[15-c];
}
//------------------------------------------------------------------------------------------------------------------------------------------
inline void __vectorcall ErstellSchlussel_61(STSchlusselFeile& stSchlusselFeile)
{
 char c; long long llZahl;
 llZahl = -1653245585205122668 + stSchlusselFeile.llZufall;
 for(c = 0; c < 8; c++) stSchlusselFeile.pstSchlussel->vbSchlussel[c] = ((char*)&llZahl)[7-c];
 llZahl >>= 2;
 llZahl += stSchlusselFeile.llZufall;
 for(c = 8; c < 16; c++) stSchlusselFeile.pstSchlussel->vbSchlussel[c] = ((char*)&llZahl)[15-c];
}
//------------------------------------------------------------------------------------------------------------------------------------------
inline void __vectorcall ErstellSchlussel_62(STSchlusselFeile& stSchlusselFeile)
{
 char c; long long llZahl;
 llZahl = 1582601127678337910 - stSchlusselFeile.llZufall;
 for(c = 0; c < 8; c++) stSchlusselFeile.pstSchlussel->vbSchlussel[c] = ((char*)&llZahl)[7-c];
 llZahl >>= 1;
 llZahl += stSchlusselFeile.llZufall;
 for(c = 8; c < 16; c++) stSchlusselFeile.pstSchlussel->vbSchlussel[c] = ((char*)&llZahl)[15-c];
}
//------------------------------------------------------------------------------------------------------------------------------------------
inline void __vectorcall ErstellSchlussel_63(STSchlusselFeile& stSchlusselFeile)
{
 char c; long long llZahl;
 llZahl = -2051129003975126643 + stSchlusselFeile.llZufall;
 for(c = 0; c < 8; c++) stSchlusselFeile.pstSchlussel->vbSchlussel[c] = ((char*)&llZahl)[7-c];
 llZahl >>= 2;
 llZahl += stSchlusselFeile.llZufall;
 for(c = 8; c < 16; c++) stSchlusselFeile.pstSchlussel->vbSchlussel[c] = ((char*)&llZahl)[15-c];
}
//------------------------------------------------------------------------------------------------------------------------------------------
inline void __vectorcall ErstellSchlussel_64(STSchlusselFeile& stSchlusselFeile)
{
 char c; long long llZahl;
 llZahl = 3456500244768578936 - stSchlusselFeile.llZufall;
 for(c = 0; c < 8; c++) stSchlusselFeile.pstSchlussel->vbSchlussel[c] = ((char*)&llZahl)[7-c];
 llZahl >>= 3;
 llZahl -= stSchlusselFeile.llZufall;
 for(c = 8; c < 16; c++) stSchlusselFeile.pstSchlussel->vbSchlussel[c] = ((char*)&llZahl)[15-c];
}
//------------------------------------------------------------------------------------------------------------------------------------------
inline void __vectorcall ErstellSchlussel_65(STSchlusselFeile& stSchlusselFeile)
{
 char c; long long llZahl;
 llZahl = -1426523789305478473 + stSchlusselFeile.llZufall;
 for(c = 0; c < 8; c++) stSchlusselFeile.pstSchlussel->vbSchlussel[c] = ((char*)&llZahl)[7-c];
 llZahl >>= 2;
 llZahl += stSchlusselFeile.llZufall;
 for(c = 8; c < 16; c++) stSchlusselFeile.pstSchlussel->vbSchlussel[c] = ((char*)&llZahl)[15-c];
}
//------------------------------------------------------------------------------------------------------------------------------------------
inline void __vectorcall ErstellSchlussel_66(STSchlusselFeile& stSchlusselFeile)
{
 char c; long long llZahl;
 llZahl = 3457428034485856704 - stSchlusselFeile.llZufall;
 for(c = 0; c < 8; c++) stSchlusselFeile.pstSchlussel->vbSchlussel[c] = ((char*)&llZahl)[7-c];
 llZahl >>= 1;
 llZahl += stSchlusselFeile.llZufall;
 for(c = 8; c < 16; c++) stSchlusselFeile.pstSchlussel->vbSchlussel[c] = ((char*)&llZahl)[15-c];
}
//------------------------------------------------------------------------------------------------------------------------------------------
inline void __vectorcall ErstellSchlussel_67(STSchlusselFeile& stSchlusselFeile)
{
 char c; long long llZahl;
 llZahl = -1757847789402359314 + stSchlusselFeile.llZufall;
 for(c = 0; c < 8; c++) stSchlusselFeile.pstSchlussel->vbSchlussel[c] = ((char*)&llZahl)[7-c];
 llZahl >>= 2;
 llZahl += stSchlusselFeile.llZufall;
 for(c = 8; c < 16; c++) stSchlusselFeile.pstSchlussel->vbSchlussel[c] = ((char*)&llZahl)[15-c];
}
//------------------------------------------------------------------------------------------------------------------------------------------
inline void __vectorcall ErstellSchlussel_68(STSchlusselFeile& stSchlusselFeile)
{
 char c; long long llZahl;
 llZahl = 1234776752083468432 - stSchlusselFeile.llZufall;
 for(c = 0; c < 8; c++) stSchlusselFeile.pstSchlussel->vbSchlussel[c] = ((char*)&llZahl)[7-c];
 llZahl >>= 3;
 llZahl += stSchlusselFeile.llZufall;
 for(c = 8; c < 16; c++) stSchlusselFeile.pstSchlussel->vbSchlussel[c] = ((char*)&llZahl)[15-c];
}
//------------------------------------------------------------------------------------------------------------------------------------------
inline void __vectorcall ErstellSchlussel_69(STSchlusselFeile& stSchlusselFeile)
{
 char c; long long llZahl;
 llZahl = -1340034558612590125 + stSchlusselFeile.llZufall;
 for(c = 0; c < 8; c++) stSchlusselFeile.pstSchlussel->vbSchlussel[c] = ((char*)&llZahl)[7-c];
 llZahl >>= 1;
 llZahl -= stSchlusselFeile.llZufall;
 for(c = 8; c < 16; c++) stSchlusselFeile.pstSchlussel->vbSchlussel[c] = ((char*)&llZahl)[15-c];
}
//------------------------------------------------------------------------------------------------------------------------------------------