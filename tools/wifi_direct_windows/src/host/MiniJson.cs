using System;
using System.Collections.Generic;
using System.Globalization;
using System.Text;

namespace FastShare.WiFiDirect.Windows.Host
{
    internal sealed class JsonParseException : Exception
    {
        public JsonParseException(string code) : base(code) { }
    }

    /// <summary>
    /// Small strict JSON reader/writer for the private bridge protocol. No type
    /// coercion, no comments, no trailing commas, no duplicate keys. Integer
    /// literals become Int64; fractional/exponent literals become Double.
    /// </summary>
    internal static class MiniJson
    {
        public static bool TryParseObject(string text, out Dictionary<string, object> value, out string errorCode)
        {
            value = null;
            errorCode = null;
            if (text == null) { errorCode = "invalid_json"; return false; }
            try
            {
                Parser parser = new Parser(text);
                object parsed = parser.ParseDocument();
                Dictionary<string, object> obj = parsed as Dictionary<string, object>;
                if (obj == null) { errorCode = "invalid_request"; return false; }
                value = obj;
                return true;
            }
            catch (JsonParseException ex)
            {
                errorCode = ex.Message;
                return false;
            }
        }

        public static string Quote(string value)
        {
            if (value == null) return "null";
            StringBuilder sb = new StringBuilder(value.Length + 2);
            sb.Append('"');
            for (int i = 0; i < value.Length; i++)
            {
                char c = value[i];
                switch (c)
                {
                    case '"': sb.Append("\\\""); break;
                    case '\\': sb.Append("\\\\"); break;
                    case '\b': sb.Append("\\b"); break;
                    case '\f': sb.Append("\\f"); break;
                    case '\n': sb.Append("\\n"); break;
                    case '\r': sb.Append("\\r"); break;
                    case '\t': sb.Append("\\t"); break;
                    default:
                        if (c < 0x20 || c > 0x7e) sb.Append("\\u").Append(((int)c).ToString("x4", CultureInfo.InvariantCulture));
                        else sb.Append(c);
                        break;
                }
            }
            sb.Append('"');
            return sb.ToString();
        }

        private sealed class Parser
        {
            private const int MaxDepth = 32;
            private readonly string _text;
            private int _index;

            public Parser(string text)
            {
                _text = text ?? string.Empty;
                _index = 0;
            }

            public object ParseDocument()
            {
                SkipWhitespace();
                object value = ParseValue(0);
                SkipWhitespace();
                if (_index != _text.Length) throw new JsonParseException("invalid_json");
                return value;
            }

            private object ParseValue(int depth)
            {
                if (depth > MaxDepth) throw new JsonParseException("invalid_json");
                SkipWhitespace();
                if (_index >= _text.Length) throw new JsonParseException("invalid_json");
                char c = _text[_index];
                if (c == '{') return ParseObject(depth);
                if (c == '[') return ParseArray(depth);
                if (c == '"') return ParseString();
                if (c == 't') { ExpectLiteral("true"); return true; }
                if (c == 'f') { ExpectLiteral("false"); return false; }
                if (c == 'n') { ExpectLiteral("null"); return null; }
                if (c == '-' || (c >= '0' && c <= '9')) return ParseNumber();
                throw new JsonParseException("invalid_json");
            }

            private Dictionary<string, object> ParseObject(int depth)
            {
                Dictionary<string, object> result = new Dictionary<string, object>(StringComparer.Ordinal);
                _index++; // {
                SkipWhitespace();
                if (Peek('}')) { _index++; return result; }
                while (true)
                {
                    SkipWhitespace();
                    if (!Peek('"')) throw new JsonParseException("invalid_json");
                    string key = ParseString();
                    if (result.ContainsKey(key)) throw new JsonParseException("invalid_json");
                    SkipWhitespace();
                    if (!Peek(':')) throw new JsonParseException("invalid_json");
                    _index++;
                    object value = ParseValue(depth + 1);
                    result[key] = value;
                    SkipWhitespace();
                    if (Peek(',')) { _index++; continue; }
                    if (Peek('}')) { _index++; break; }
                    throw new JsonParseException("invalid_json");
                }
                return result;
            }

            private List<object> ParseArray(int depth)
            {
                List<object> result = new List<object>();
                _index++; // [
                SkipWhitespace();
                if (Peek(']')) { _index++; return result; }
                while (true)
                {
                    result.Add(ParseValue(depth + 1));
                    SkipWhitespace();
                    if (Peek(',')) { _index++; continue; }
                    if (Peek(']')) { _index++; break; }
                    throw new JsonParseException("invalid_json");
                }
                return result;
            }

            private string ParseString()
            {
                _index++; // opening quote
                StringBuilder sb = new StringBuilder();
                while (_index < _text.Length)
                {
                    char c = _text[_index++];
                    if (c == '"') return sb.ToString();
                    if (c < 0x20) throw new JsonParseException("invalid_json");
                    if (c != '\\') { sb.Append(c); continue; }
                    if (_index >= _text.Length) throw new JsonParseException("invalid_json");
                    char escape = _text[_index++];
                    switch (escape)
                    {
                        case '"': sb.Append('"'); break;
                        case '\\': sb.Append('\\'); break;
                        case '/': sb.Append('/'); break;
                        case 'b': sb.Append('\b'); break;
                        case 'f': sb.Append('\f'); break;
                        case 'n': sb.Append('\n'); break;
                        case 'r': sb.Append('\r'); break;
                        case 't': sb.Append('\t'); break;
                        case 'u':
                            if (_index + 4 > _text.Length) throw new JsonParseException("invalid_json");
                            int code;
                            if (!int.TryParse(_text.Substring(_index, 4), NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out code))
                                throw new JsonParseException("invalid_json");
                            sb.Append((char)code);
                            _index += 4;
                            break;
                        default: throw new JsonParseException("invalid_json");
                    }
                }
                throw new JsonParseException("invalid_json");
            }

            private object ParseNumber()
            {
                int start = _index;
                if (Peek('-')) _index++;
                if (_index >= _text.Length) throw new JsonParseException("invalid_json");
                if (_text[_index] == '0')
                {
                    _index++;
                }
                else if (_text[_index] >= '1' && _text[_index] <= '9')
                {
                    while (_index < _text.Length && char.IsDigit(_text[_index])) _index++;
                }
                else
                {
                    throw new JsonParseException("invalid_json");
                }
                bool isInteger = true;
                if (_index < _text.Length && _text[_index] == '.')
                {
                    isInteger = false;
                    _index++;
                    if (_index >= _text.Length || !char.IsDigit(_text[_index])) throw new JsonParseException("invalid_json");
                    while (_index < _text.Length && char.IsDigit(_text[_index])) _index++;
                }
                if (_index < _text.Length && (_text[_index] == 'e' || _text[_index] == 'E'))
                {
                    isInteger = false;
                    _index++;
                    if (_index < _text.Length && (_text[_index] == '+' || _text[_index] == '-')) _index++;
                    if (_index >= _text.Length || !char.IsDigit(_text[_index])) throw new JsonParseException("invalid_json");
                    while (_index < _text.Length && char.IsDigit(_text[_index])) _index++;
                }
                string token = _text.Substring(start, _index - start);
                if (isInteger)
                {
                    long integer;
                    if (!long.TryParse(token, NumberStyles.AllowLeadingSign, CultureInfo.InvariantCulture, out integer))
                        throw new JsonParseException("invalid_json");
                    return integer;
                }
                double number;
                if (!double.TryParse(token, NumberStyles.Float, CultureInfo.InvariantCulture, out number) || double.IsNaN(number) || double.IsInfinity(number))
                    throw new JsonParseException("invalid_json");
                return number;
            }

            private void ExpectLiteral(string literal)
            {
                if (_index + literal.Length > _text.Length || string.CompareOrdinal(_text, _index, literal, 0, literal.Length) != 0)
                    throw new JsonParseException("invalid_json");
                _index += literal.Length;
            }

            private bool Peek(char c)
            {
                return _index < _text.Length && _text[_index] == c;
            }

            private void SkipWhitespace()
            {
                while (_index < _text.Length)
                {
                    char c = _text[_index];
                    if (c == ' ' || c == '\t' || c == '\r' || c == '\n') _index++;
                    else break;
                }
            }
        }
    }
}
