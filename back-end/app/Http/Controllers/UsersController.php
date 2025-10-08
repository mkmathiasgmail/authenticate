<?php

namespace App\Http\Controllers;

use Illuminate\Http\Request;
use App\Models\User;
use Illuminate\Support\Facades\Hash;
use Tymon\JWTAuth\Contracts\JWTSubject;
use Illuminate\Support\Facades\Validator;
use Tymon\JWTAuth\Facades\JWTAuth;
use Tymon\JWTAuth\Exceptions\TokenInvalidException;
use Tymon\JWTAuth\Exceptions\TokenExpiredException;
use Tymon\JWTAuth\Exceptions\JWTException;



class UsersController extends Controller
{
    public function register(Request $request) {
        $validator = Validator::make($request->all(), [
          'name' => 'required|string|max:255',
          'email' => 'required|string|email|unique:users,email',
          'password' => 'required|string|max:15|min:8',


        ]);

        if ($validator->fails()) {
           return  response()->json(['error' => $validator->errors()], 400);
        }

        $user = User::create([
            'name' => $request->name,
            'email' => $request->email,
            'password' =>Hash::make($request->password)
        ]);

        $token = JWTAuth::fromUser($user);


        return response()->json(['message' => 'User created successfully', 'user' => $user,
        'token' => $token], 201);
    }




    public function login(Request $request)
    {
        $request->validate([
            'email' => 'required|string|email',
            'password' => 'required|max:15|min:8',
        ]);

        $user = User::where('email', $request->email)->first();

        if (!$user) {
            return response()->json([
                'error' => 'Invalid email',

            ], 401);

        }

        if (!Hash::check($request->password, $user->password)) {
            return response()->json([
                'error' => 'Invalid password',

            ], 401);
        }






        $token = JWTAuth::fromUser($user);


        return response()->json([
            'message' => 'Login successfully',
            'user' => $user->makeHidden(['password']),
            'token' => $token
        ], 201);
    }


    public function dashboard(Request $request)
    {
        try {

            if (!$request->hasHeader('Authorization')) {
                return response()->json(['error' => 'Authorization token is missing'], 401);
            }

            $user = JWTAuth::user();

            return response()->json(['message' => 'Login Successfully', 'user' => $user]);
        } catch (TokenInvalidException $e) {
            return response()->json(['error' => 'Token Invalid!'], 401);
        } catch (TokenExpiredException $e) {
            return response()->json(['error' => 'Token is Expired'], 401);
        } catch (JWTException $e) {
            return response()->json(['error' => 'Token could not be parsed'], 401);
        }
    }


    public function logout(Request $request)
    {
        try {
            $authorizationHeader = $request->header('Authorization');
            if (!$authorizationHeader) {
                return response()->json(['error' => 'Token Not Provided'], 401);
            }

            $token = str_replace('Bearer ', '', $authorizationHeader);

            JWTAuth::setToken($token)->invalidate();
            return response()->json(['message' => 'Logged out successfully'], 200);
        } catch (JWTException $e) {
            return response()->json(['error' => 'Failed to logout, token is invalid!'], 401);
        }
    }


}
